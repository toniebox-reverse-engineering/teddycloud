"""MCP server for TeddyCloud: a small set of tools for everyday jobs, over stdio. Setup: README.md."""

import json
import os
import posixpath
import threading
import urllib.parse
from typing import Annotated

import httpx
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import AfterValidator, Field

BASE = os.environ.get("TEDDYCLOUD_URL") or "http://localhost"
USER = os.environ.get("TEDDYCLOUD_USER")
PASSWORD = os.environ.get("TEDDYCLOUD_PASSWORD")
# the only place that decides whether an agent can change anything
WRITE = os.environ.get("TEDDYCLOUD_MCP_WRITE") == "1"

READ_OPERATIONS = {"listBoxes", "listTags", "getTagInfo", "listFilesV2", "searchToniesJson", "getSetting", "getStats"}
WRITE_OPERATIONS = {"assignUnknownTag", "setSetting", "encodeFiles", "listCustomTonies", "upsertCustomTonies",
                    "moveFile", "createDirectory"}
BOX_SETTINGS = {"speaker_limit": "toniebox.max_vol_spk", "headphone_limit": "toniebox.max_vol_hdp",
                "led": "toniebox.led", "slap_to_skip": "toniebox.slap_enabled",
                "slap_back_left": "toniebox.slap_back_left"}
LIBRARY = {"special": "library"}


def given(**values):
    return {name: value for name, value in values.items() if value is not None}


class Unanswered(ToolError):
    """The request was sent and no answer came in time: TeddyCloud may still be working on it."""


class Api:
    """Calls operations by operationId, taking method and path from the server's own OpenAPI document."""

    def __init__(self, needed):
        self.http = httpx.Client(base_url=BASE, timeout=60)
        self._login_lock = threading.Lock()
        # set once the server refused the login: it locks an address after five failures
        self._refused = None
        self.operations = self._read_spec()
        if missing := needed - self.operations.keys():
            raise ToolError(f"This TeddyCloud does not describe the operations {', '.join(sorted(missing))} "
                            "in /api/openapi.json. Update TeddyCloud or this MCP server.")

    def _read_spec(self):
        response = self._send("GET", "/api/openapi.json")
        if response.status_code == 401:
            self._login(None)
            response = self._send("GET", "/api/openapi.json")
        try:
            response.raise_for_status()
            return {operation["operationId"]: (method.upper(), path)
                    for path, item in response.json()["paths"].items()
                    for method, operation in item.items() if "operationId" in operation}
        except (httpx.HTTPStatusError, ValueError, KeyError, TypeError, AttributeError):
            raise ToolError(f"{BASE} does not serve /api/openapi.json (HTTP {response.status_code}). "
                            "It needs a TeddyCloud newer than 0.7.1.") from None

    def _send(self, method, path, **request):
        try:
            return self.http.request(method, path, **request)
        except httpx.RemoteProtocolError:
            # TeddyCloud closes the connection without an answer for some bad requests
            raise ToolError("TeddyCloud rejected the request without giving a reason. "
                            "Check that the tag, file or folder exists.") from None
        except (httpx.ReadTimeout, httpx.WriteTimeout):
            raise Unanswered("TeddyCloud has not answered yet and may still be working on this. "
                             "Check the result before trying again.") from None
        except (httpx.HTTPError, httpx.InvalidURL) as error:
            raise ToolError(f"Cannot reach TeddyCloud at {BASE}: {error}") from None

    def _login(self, expired):
        """Logs in once. `expired` is the Authorization header the server just rejected."""
        with self._login_lock:
            if self._refused:
                raise ToolError(self._refused)
            if self.http.headers.get("Authorization") != expired:
                return  # another call has logged in meanwhile
            if not USER or not PASSWORD:
                raise ToolError("TeddyCloud asks for a login. Set TEDDYCLOUD_USER and TEDDYCLOUD_PASSWORD.")
            response = self._send("POST", "/api/auth/login", json={"username": USER, "password": PASSWORD})
            if response.is_client_error:
                self._refused = (f"TeddyCloud refused the login (HTTP {response.status_code}). Not trying again, "
                                 "to avoid a lockout. Correct the user and password, then restart the MCP server.")
                raise ToolError(self._refused)
            if not response.is_success:
                raise ToolError(f"TeddyCloud could not log in (HTTP {response.status_code}).")
            self.http.headers["Authorization"] = "Bearer " + response.json()["token"]

    def raw(self, method, path, missing_ok=False, **request):
        sent_with = self.http.headers.get("Authorization")
        response = self._send(method, path, **request)
        if response.status_code == 401:
            self._login(sent_with)
            response = self._send(method, path, **request)
        if missing_ok and response.status_code == 404:
            return None
        if not response.is_success:
            raise ToolError(f"TeddyCloud answered {response.status_code}: {response.text.strip()[:200]}")
        return response

    def call(self, operation, path_values=None, **request):
        method, path = self.operations[operation]
        return self.raw(method, path.format(**(path_values or {})), **request)


def library_path(value):
    """One spelling per file, so that checks comparing paths cannot be passed by writing a path differently."""
    value = value.removeprefix("lib://")
    if ".." in value.split("/") or "\\" in value:
        raise ValueError("the path must stay inside the library")
    value = posixpath.normpath("/" + value).lstrip("/")
    if not value:
        raise ValueError("the path names no file or folder")
    # the server drops longer values without an error
    if len(value.encode()) > 240:
        raise ValueError("the path is longer than 240 bytes")
    return value


Box = Annotated[str | None, Field(description="Box ID from list_boxes. Omit for the shared base content.")]
BoxId = Annotated[str, Field(description="Box ID from list_boxes.")]
Ruid = Annotated[str, Field(pattern="^[0-9a-fA-F]{16}$", description="Tag ID, 16 hex characters.")]
LibraryPath = Annotated[str, Field(description="Path in the library, with or without lib://."),
                        AfterValidator(library_path)]
VolumeLimit = Annotated[int | None, Field(ge=0, le=3, description="0=25%, 1=50%, 2=75%, 3=100%")]

READ = ToolAnnotations(read_only_hint=True, open_world_hint=False)
ADD = ToolAnnotations(read_only_hint=False, destructive_hint=False, idempotent_hint=False, open_world_hint=False)
REPLACE = ToolAnnotations(read_only_hint=False, destructive_hint=True, idempotent_hint=True, open_world_hint=False)
MOVE = ToolAnnotations(read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False)


def library_folder(value):
    """A folder to list, which unlike any other library path may be the root."""
    return "/" if value.removeprefix("lib://").strip("/") == "" else "/" + library_path(value)


LibraryFolder = Annotated[str, AfterValidator(library_folder)]


def build_server():
    api = Api(READ_OPERATIONS | (WRITE_OPERATIONS if WRITE else set()))
    mcp = MCPServer("teddycloud", instructions=(
        "Manage a self-hosted TeddyCloud: Tonieboxes, tags and the audio library. "
        "Library audio is addressed as lib://<path>. Settings reach a box at its next check-in, not at once."))

    def boxes():
        return api.call("listBoxes").json()["boxes"]

    def known(box):
        """TeddyCloud silently uses the shared base settings and content for an unknown box ID, so refuse one."""
        if box is not None and box not in {entry["ID"] for entry in boxes()}:
            raise ToolError(f"No box has the ID {box!r}. Read the IDs with list_boxes.")
        return box

    def tags(box):
        return api.call("listTags", params=given(overlay=box)).json()["tags"]

    def summary(tag):
        info = tag.get("tonieInfo", {})
        seconds = tag.get("lengthSeconds")
        return {"ruid": tag.get("ruid"),
                "title": " - ".join(part for part in (info.get("series"), info.get("episode")) if part) or None,
                "model": info.get("model") or None, "source": tag.get("source") or None,
                "has_audio": tag.get("exists"), "damaged": tag.get("corrupt"), "claimed": tag.get("claimed"),
                "nocloud": tag.get("nocloud"), "original_tonie": tag.get("isOriginalTonie"),
                "minutes": round(seconds / 60, 1) if seconds else None}

    def read_tag(ruid, box, check_audio=False):
        try:
            tag = api.call("getTagInfo", params=given(ruid=ruid.lower(), overlay=box,
                                                      validate="true" if check_audio else None)).json()["tagInfo"]
        except ToolError as error:
            raise ToolError(f"Cannot read tag {ruid}. Read the IDs with list_tags. {error}") from None
        return summary(tag) | {"uid": tag.get("uid"), "track_seconds": tag.get("trackSeconds")}

    def list_folder(path):
        files = api.call("listFilesV2", params={**LIBRARY, "path": path}).json()["files"]
        return [entry for entry in files if entry["name"] != ".."]

    def library_entry(path):
        folder, _, name = path.rpartition("/")
        return next((entry for entry in list_folder("/" + folder) if entry["name"] == name), None)

    def require_playable(path):
        if not (library_entry(path) or {}).get("tafHeader", {}).get("valid"):
            raise ToolError(f"'{path}' is not a playable TAF file in the library. Encode it first with encode_audio.")

    @mcp.tool(annotations=READ)
    def list_boxes() -> list[dict]:
        """List the Tonieboxes this server knows, with the tag on each box right now if the box reports it."""
        return [{"id": box["ID"], "name": box["boxName"], "model": box["boxModel"], "current_tag": box["currentTag"]}
                for box in boxes()]

    @mcp.tool(annotations=READ)
    def list_tags(text: str = "", without_audio: bool = False, box: Box = None,
                  limit: Annotated[int, Field(ge=1, le=200)] = 50) -> dict:
        """Find tags (Tonie figures and custom NFC tags) by title, model, source or ID, or only those without audio."""
        found = []
        for tag in map(summary, (tag for tag in tags(known(box)) if tag.get("type") == "tag")):
            words = " ".join(tag[key] or "" for key in ("ruid", "title", "model", "source"))
            if text.casefold() in words.casefold() and not (without_audio and tag["has_audio"]):
                found.append(tag)
        return {"total": len(found), "tags": found[:limit]}

    @mcp.tool(annotations=READ)
    def get_tag(ruid: Ruid, box: Box = None, check_audio: bool = False) -> dict:
        """Read one tag. check_audio reads the whole audio file to find damage, which is slow for long audio."""
        return read_tag(ruid, known(box), check_audio)

    @mcp.tool(annotations=READ)
    def browse_library(path: LibraryFolder = "/") -> list[dict]:
        """List one library folder. Playable files are TAF files and carry their length."""
        entries = []
        for entry in list_folder(path):
            header = entry.get("tafHeader", {})
            entries.append(given(name=entry["name"], folder=True if entry["isDir"] else None,
                                 playable=True if header.get("valid") else None,
                                 seconds=header.get("lengthSeconds"), bytes=None if entry["isDir"] else entry["size"]))
        return entries

    @mcp.tool(annotations=READ)
    def search_tonies(text: Annotated[str, Field(min_length=2)]) -> list[dict]:
        """Search the Tonies database by article number, series or episode. Use the model to label a tag."""
        found = api.call("searchToniesJson", params={"searchModel": text, "searchSeries": text,
                                                     "searchEpisode": text}).json()
        return [{"model": entry["model"], "series": entry["series"], "episode": entry["episode"],
                 "language": entry.get("language")} for entry in found]

    def read_settings(box):
        values = {}
        for key, name in BOX_SETTINGS.items():
            text = api.call("getSetting", {"name": name}, params={"overlay": box}).text
            values[key] = json.loads(text) if text in ("true", "false") or text.isdigit() else text
        return values

    @mcp.tool(annotations=READ)
    def get_box_settings(box: BoxId) -> dict:
        """Read a box's volume limits, LED mode and slap settings."""
        return read_settings(known(box))

    @mcp.tool(annotations=READ)
    def server_status() -> dict:
        """Read the server's counters, for example connections and cloud requests."""
        return {stat["ID"]: stat["value"] for stat in api.call("getStats").json()["stats"]}

    if not WRITE:
        return mcp

    @mcp.tool(annotations=REPLACE)
    def assign_audio(ruid: Ruid, library_path: LibraryPath,
                     model: Annotated[str | None, Field(
                         max_length=64, description="Model from search_tonies, to show its title and picture.")] = None,
                     box: Box = None) -> dict:
        """Make a known tag play an audio file from the library. The tag stops asking the manufacturer's cloud
        for its audio. The answer holds the old source and nocloud value."""
        require_playable(library_path)
        before = read_tag(ruid, known(box))
        source = "lib://" + library_path
        # not in the OpenAPI document: the server has this route outside /api
        api.raw("POST", f"/content/json/set/{ruid.lower()}", params=given(overlay=box),
                data=given(source=source, tonie_model=model, nocloud="true"))
        after = read_tag(ruid, box)
        if after["source"] != source:
            raise ToolError(f"TeddyCloud kept the source {after['source']!r}")
        return {"before": {"source": before["source"], "nocloud": before["nocloud"]}, "tag": after}

    @mcp.tool(annotations=REPLACE)
    def assign_next_new_tag(library_path: LibraryPath) -> str:
        """Give a library audio file to the next tag without audio on the server that any box asks for: a new tag,
        a known empty one or an original Tonie whose audio is not stored yet. No other such tag may be placed
        first. Only one file waits at a time; a new call replaces it."""
        require_playable(library_path)
        api.call("assignUnknownTag", params={**LIBRARY, "path": library_path})
        return "Place the tag on a box now, and no other tag without audio before it."

    @mcp.tool(annotations=REPLACE)
    def change_box_settings(box: BoxId, speaker_limit: VolumeLimit = None, headphone_limit: VolumeLimit = None,
                            led: Annotated[int | None, Field(ge=0, le=2, description="0=on, 1=off, 2=dimmed")] = None,
                            slap_to_skip: bool | None = None, slap_back_left: bool | None = None) -> dict:
        """Change a box's volume limits, LED or slap settings. They reach the box at its next check-in, not at once."""
        changes = given(speaker_limit=speaker_limit, headphone_limit=headphone_limit, led=led,
                        slap_to_skip=slap_to_skip, slap_back_left=slap_back_left)
        if not changes:
            raise ToolError("Name at least one setting to change.")
        known(box)
        for key, value in changes.items():
            api.call("setSetting", {"name": BOX_SETTINGS[key]}, params={"overlay": box}, content=json.dumps(value))
        return read_settings(box)

    @mcp.tool(annotations=ADD)
    def encode_audio(sources: Annotated[list[LibraryPath], Field(min_length=1, max_length=99)],
                     target: LibraryPath) -> str:
        """Turn audio files in the library into one playable TAF file, one chapter per file. Never overwrites a file."""
        body = urllib.parse.urlencode([("source", source) for source in sources] + [("target", target)])
        try:
            api.call("encodeFiles", params=LIBRARY, content=body,
                     headers={"Content-Type": "application/x-www-form-urlencoded"}, timeout=600)
        except Unanswered as error:
            raise ToolError(f"{error} Do not use lib://{target} until the encoding has finished: "
                            "the unfinished file already counts as playable.") from None
        require_playable(target)
        return f"lib://{target}"

    @mcp.tool(annotations=REPLACE)
    def save_custom_tonie(model: Annotated[str, Field(min_length=1)], series: str | None = None,
                          episode: str | None = None, picture_url: str | None = None,
                          tracks: list[str] | None = None) -> dict:
        """Add or update the entry of a self-made Tonie, so tags can show its title and picture. Fields you
        omit keep their value. A new entry needs a series."""
        entries = api.call("listCustomTonies").json()
        # the server compares models without regard to ASCII case and replaces the whole entry
        old = next((entry for entry in entries
                    if str(entry.get("model", "")).encode().lower() == model.encode().lower()), {})
        entry = {"model": model} | old | given(series=series, episodes=episode, pic=picture_url, tracks=tracks)
        if not entry.get("series"):
            raise ToolError("A new entry needs a series.")
        api.call("upsertCustomTonies", json=[entry])
        return entry

    def server_folder(name):
        return api.call("getSetting", {"name": name}).text

    def used_by_tag(path):
        """The ID of a tag whose audio a move of this library path would take away: the tag's source, a file
        its playlist names, or the folder its random pool picks from."""
        library = server_folder("internal.librarydirfull")
        data = server_folder("internal.datadirfull")
        content = server_folder("internal.contentdirfull")
        # the prefixes TeddyCloud resolves in a source or playlist entry
        prefixes = {"lib://": library, "lib-global://": library, "data://": data, "data-global://": data,
                    "content://": content, "content-global://": content}

        def resolve(source):
            for prefix, folder in prefixes.items():
                if source.startswith(prefix):
                    source = f"{folder}/{source[len(prefix):]}"
                    break
            return posixpath.normpath(source.replace("\\", "/"))

        def at_or_below(source, folder):
            # ignoring case, as a Windows or macOS server does
            inner, outer = resolve(source).casefold(), resolve(folder).casefold()
            return inner == outer or inner.startswith(outer + "/")

        moved = f"lib://{path}"
        parent = path.rpartition("/")[0]
        # a pool picks the files directly in its folder, not its subfolders
        moves_a_file = not library_entry(path)["isDir"]
        playlists = {}

        def playlist(source):
            """The files a playlist names and, for a random pool, its folder."""
            is_url = "://" in source and not source.startswith(tuple(prefixes))
            if is_url or not source.casefold().endswith(".tap"):
                return [], ""
            if source not in playlists:
                unreadable = ToolError(f"A tag plays the playlist '{source}', which cannot be read, so it may use "
                                       f"'{path}'. Repair the playlist or give the tag other audio first.")
                file = resolve(source)
                for folder, params in ((library, LIBRARY), (content, {})):
                    if at_or_below(file, folder):
                        relative = posixpath.relpath(file, resolve(folder))
                        break
                else:
                    raise unreadable
                try:
                    response = api.raw("GET", "/content/" + urllib.parse.quote(relative), params=params,
                                       missing_ok=True)
                    tap = response.json() if response else {}
                    files = [tap.get("filepath")] + [entry.get("filepath") for entry in tap.get("files", [])]
                    pool = tap.get("directory") if tap.get("type") == "random" else ""
                    playlists[source] = [file for file in files if file], pool or ""
                except (ToolError, ValueError, AttributeError, TypeError):
                    raise unreadable from None
            return playlists[source]

        for box in [None] + [entry["ID"] for entry in boxes()]:
            for tag in tags(box):
                source = tag.get("source") or ""
                if not source:
                    continue
                files, pool = playlist(source)
                if any(at_or_below(used, moved) for used in [source, *files]):
                    return tag["ruid"]
                if pool and (at_or_below(pool, moved)
                             or (moves_a_file and resolve(pool).casefold() == resolve(f"lib://{parent}").casefold())):
                    return tag["ruid"]
        return None

    @mcp.tool(annotations=MOVE)
    def move_library_file(source: LibraryPath, target: LibraryPath) -> str:
        """Move or rename a library file or folder. Refused while a tag plays audio from it."""
        # ruled out first, so that after a server error an existing target can only come from this move
        if not library_entry(source):
            raise ToolError(f"'{source}' is not in the library.")
        if library_entry(target):
            raise ToolError(f"'{target}' is already in the library.")
        if ruid := used_by_tag(source):
            raise ToolError(f"Tag {ruid} plays audio from '{source}' and would lose it. "
                            "Assign it other audio with assign_audio first.")
        try:
            api.call("moveFile", params=LIBRARY, data={"source": source, "target": target})
        except ToolError:
            # TeddyCloud answers 500 after it has moved a folder, because it only looks for a file there
            if library_entry(source) or not library_entry(target):
                raise
        return f"lib://{target}"

    @mcp.tool(annotations=ADD)
    def create_library_folder(path: LibraryPath) -> str:
        """Create a folder in the library."""
        api.call("createDirectory", params=LIBRARY, content=path)
        return f"lib://{path}"

    return mcp


def main():
    try:
        server = build_server()
    except ToolError as error:
        raise SystemExit(f"teddycloud-mcp: {error}") from None
    server.run()


if __name__ == "__main__":
    main()
