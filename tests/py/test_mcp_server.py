"""
The MCP server in mcp/ against the sandboxed server and a simulated box, started the way an MCP
client starts it (stdio). Intents: the builder specification of
https://github.com/toniebox-reverse-engineering/teddycloud/issues/671 and its guards.

    pip install -r mcp/requirements.txt
    make test_py TESTS=mcp_server
"""

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlencode, urlparse

import pytest

pytest.importorskip("mcp.server.mcpserver", reason="needs: pip install -r mcp/requirements.txt")
from anyio.from_thread import start_blocking_portal  # noqa: E402
from mcp import Client, StdioServerParameters  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests"))
from sim.box import Box  # noqa: E402

SERVER = REPO / "mcp" / "teddycloud_mcp.py"
BASE_URL = os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80")
BASE = urlparse(BASE_URL)
SANDBOX = os.environ.get("TC_SANDBOX")
HTTPS_API_PORT = int(os.environ.get("TEDDYCLOUD_HTTPS_API_PORT", "0"))

pytestmark = pytest.mark.skipif(not SANDBOX or not HTTPS_API_PORT, reason="needs the sandbox from tests/py/with_server.sh")

READ_TOOLS = {"list_boxes", "list_tags", "get_tag", "browse_library", "search_tonies", "get_box_settings", "server_status"}
CHANGE_TOOLS = {"assign_audio", "assign_next_new_tag", "change_box_settings", "encode_audio", "save_custom_tonie",
                "move_library_file", "create_library_folder"}
BOX_ID = "deadbeef0001"
# content requests carry the tag's auth; any value does for a tag the server has no record of
TAG_AUTH = {"Authorization": "BD " + "5a" * 32}
USER, PASSWORD = "mcp-agent", "first-password-1"


def http(method, path, body=None, headers=None):
    import http.client

    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=10)
    try:
        conn.request(method, path, body, headers or {})
        response = conn.getresponse()
        return response.status, response.read().decode(errors="replace")
    finally:
        conn.close()


def environment(write=None, url=BASE_URL, **more):
    env = {"PATH": os.environ["PATH"], "TEDDYCLOUD_URL": url, **more}
    if write is not None:
        env["TEDDYCLOUD_MCP_WRITE"] = write
    return env


class Agent:
    """One MCP session over stdio, usable from plain test functions."""

    def __init__(self, **env):
        self.client = Client(StdioServerParameters(command=sys.executable, args=[str(SERVER)], env=environment(**env)))
        self.portal_context = start_blocking_portal()
        self.portal = self.portal_context.__enter__()
        self.session = self.portal.wrap_async_context_manager(self.client)
        self.session.__enter__()

    def close(self):
        self.session.__exit__(None, None, None)
        self.portal_context.__exit__(None, None, None)

    def tools(self):
        return {tool.name for tool in self.portal.call(self.client.list_tools).tools}

    def call(self, name, **arguments):
        result = self.portal.call(self.client.call_tool, name, arguments)
        text = "".join(block.text for block in result.content)
        assert not result.is_error, text
        data = result.structured_content
        if data is None:
            return json.loads(text)
        return data["result"] if set(data) == {"result"} else data

    def refusal(self, name, **arguments):
        result = self.portal.call(self.client.call_tool, name, arguments)
        text = "".join(block.text for block in result.content)
        assert result.is_error, f"{name} was not refused: {text}"
        return text


@pytest.fixture(scope="module")
def agent():
    session = Agent(write="1")
    yield session
    session.close()


@pytest.fixture(scope="module")
def box():
    simulated = Box(BOX_ID, SANDBOX, BASE.hostname, HTTPS_API_PORT)
    assert simulated.request("GET", "/v1/time")[0] == 200
    yield simulated
    simulated.close()


def library():
    return Path(SANDBOX) / "data" / "library"


@pytest.fixture(scope="module")
def audio(agent):
    """A TAF file the server encoded from two recordings, at lib://story.taf."""
    for name, pitch in (("one.mp3", 440), ("two.mp3", 660)):
        subprocess.run(["ffmpeg", "-loglevel", "error", "-f", "lavfi", "-i", f"sine=frequency={pitch}:duration=3",
                        str(library() / name)], check=True)
    assert agent.call("encode_audio", sources=["one.mp3", "lib://two.mp3"], target="story.taf") == "lib://story.taf"
    return (library() / "story.taf").read_bytes()


def box_reads(box, ruid):
    return box.request("GET", f"/v2/content/{ruid}", headers=TAG_AUTH)


def known_tag(box, ruid):
    """A tag the server knows but has no audio for: the box asked for it once."""
    box_reads(box, ruid)
    return ruid


@pytest.mark.parametrize("write", [None, "", "0", "true"])
def test_change_tools_are_absent_without_the_switch(write):
    session = Agent(write=write)
    try:
        assert session.tools() == READ_TOOLS
        session.refusal("create_library_folder", path="must-not-exist")
        assert not (library() / "must-not-exist").exists()
    finally:
        session.close()


def test_the_switch_adds_the_seven_change_tools(agent):
    assert agent.tools() == READ_TOOLS | CHANGE_TOOLS


def test_assigned_audio_reaches_the_box(agent, box, audio):
    ruid = known_tag(box, "0a00dead500304e0")
    answer = agent.call("assign_audio", ruid=ruid, library_path="story.taf", box=BOX_ID)
    assert answer["before"] == {"source": None, "nocloud": False}
    assert answer["tag"]["source"] == "lib://story.taf"
    status, _, body = box_reads(box, ruid)
    assert status == 200
    assert body == audio

    (library() / "other.taf").write_bytes(audio)
    replaced = agent.call("assign_audio", ruid=ruid, library_path="other.taf")
    assert replaced["before"] == {"source": "lib://story.taf", "nocloud": True}


def test_assign_refuses_what_is_no_audio_file_or_no_known_tag(agent, box, audio):
    ruid = known_tag(box, "0b00dead500304e0")
    (library() / "notes.taf").write_text("not audio")
    assert "not a playable TAF" in agent.refusal("assign_audio", ruid=ruid, library_path="notes.taf")
    agent.refusal("assign_audio", ruid=ruid, library_path="no-such-folder/story.taf")
    assert agent.call("get_tag", ruid=ruid)["source"] is None
    assert "Cannot read tag" in agent.refusal("assign_audio", ruid="0f00dead500304e0", library_path="story.taf")
    assert agent.call("list_tags", text="0f00dead")["total"] == 0


def test_a_box_id_no_box_has_is_refused(agent, box, audio):
    ruid = known_tag(box, "0c00dead500304e0")
    led = http("GET", "/api/settings/get/toniebox.led")[1]
    stranger = "deadbeef9999"
    calls = [("list_tags", {}), ("get_tag", {"ruid": ruid}), ("get_box_settings", {}),
             ("assign_audio", {"ruid": ruid, "library_path": "story.taf"}),
             ("change_box_settings", {"led": (int(led) + 1) % 3})]
    for name, arguments in calls:
        assert "No box has the ID" in agent.refusal(name, box=stranger, **arguments), name
    assert http("GET", "/api/settings/get/toniebox.led")[1] == led
    assert agent.call("get_tag", ruid=ruid)["source"] is None


def test_reading_boxes_tags_library_and_counters(agent, box, audio):
    ruid = known_tag(box, "0d00dead500304e0")
    assert BOX_ID in [entry["id"] for entry in agent.call("list_boxes")]
    found = agent.call("list_tags", text="0D00DEAD", without_audio=True)
    assert [tag["ruid"] for tag in found["tags"]] == [ruid]
    assert agent.call("get_tag", ruid=ruid.upper(), check_audio=True)["has_audio"] is False
    story = next(entry for entry in agent.call("browse_library") if entry["name"] == "story.taf")
    assert story["playable"] and story["bytes"] == len(audio)
    assert int(agent.call("server_status")["cloud_requests"]) >= 0


def test_box_settings_change_for_that_box_only(agent, box):
    base = http("GET", "/api/settings/get/toniebox.max_vol_spk")[1]
    wanted = (int(base) + 1) % 4
    changed = agent.call("change_box_settings", box=BOX_ID, speaker_limit=wanted, slap_to_skip=False)
    assert (changed["speaker_limit"], changed["slap_to_skip"]) == (wanted, False)
    assert agent.call("get_box_settings", box=BOX_ID) == changed
    assert http("GET", f"/api/settings/get/toniebox.max_vol_spk?overlay={BOX_ID}")[1] == str(wanted)
    assert http("GET", "/api/settings/get/toniebox.max_vol_spk")[1] == base


def test_saving_a_custom_tonie_keeps_the_fields_left_out(agent):
    original = {"model": "MCP-1", "series": "Bedtime", "episodes": "One", "pic": "/custom_img/moon.png",
                "tracks": ["Intro", "Story"], "language": "de-de"}
    assert http("POST", "/api/toniesCustomJsonUpsert", json.dumps(original), {"Content-Type": "application/json"})[0] == 200
    agent.call("save_custom_tonie", model="mcp-1", episode="Two")
    stored = [entry for entry in json.loads(http("GET", "/api/toniesCustomJson")[1])
              if entry["model"].lower() == "mcp-1"]
    assert len(stored) == 1
    assert {key: stored[0][key] for key in original} == original | {"episodes": "Two"}
    assert agent.call("search_tonies", text="Bedtime")[0]["episode"] == "Two"
    assert "needs a series" in agent.refusal("save_custom_tonie", model="MCP-NEW", episode="x")


def test_moving_a_file_a_tag_plays_is_refused(agent, box, audio):
    (library() / "shelf").mkdir(exist_ok=True)
    (library() / "shelf" / "direct.taf").write_bytes(audio)
    (library() / "listed.taf").write_bytes(audio)
    (library() / "list.tap").write_text(json.dumps(
        {"type": "tap", "audio_id": 1, "filepath": "lib://list.cache.taf", "name": "list",
         "files": [{"filepath": "lib://listed.taf", "name": "one"}]}))
    direct = known_tag(box, "0e00dead500304e0")
    agent.call("assign_audio", ruid=direct, library_path="shelf/direct.taf")
    through_list = known_tag(box, "1000dead500304e0")
    assert http("POST", f"/content/json/set/{through_list}", "source=lib%3A%2F%2Flist.tap")[0] == 200

    for source in ("shelf/direct.taf", "lib://./shelf//direct.taf", "shelf"):
        assert direct in agent.refusal("move_library_file", source=source, target="elsewhere")
    assert through_list in agent.refusal("move_library_file", source="listed.taf", target="elsewhere.taf")
    assert (library() / "shelf" / "direct.taf").exists() and (library() / "listed.taf").exists()


def give_source(ruid, source):
    """As the web interface does: any source, which assign_audio would not accept."""
    body = urlencode({"source": source})
    assert http("POST", f"/content/json/set/{ruid}", body)[0] == 200


def test_moving_audio_a_pool_or_another_prefix_leads_to_is_refused(agent, box, audio):
    for folder in ("pool/sub", "global", "data"):
        (library() / folder).mkdir(parents=True, exist_ok=True)
    for file in ("pool/a.taf", "global/b.taf", "data/c.taf", "free.taf"):
        (library() / file).write_bytes(audio)
    (library() / "pool" / "cover.txt").write_text("not audio")
    # a space in the name: the playlist is fetched by URL
    (library() / "my pool.tap").write_text(json.dumps({"type": "random", "name": "pool", "directory": "lib://pool/"}))
    tags = {name: known_tag(box, ruid) for name, ruid in (("pool", "1300dead500304e0"), ("global", "1400dead500304e0"),
                                                          ("data", "1500dead500304e0"))}
    give_source(tags["pool"], "lib://my pool.tap")
    give_source(tags["global"], "lib-global://global/b.taf")
    give_source(tags["data"], "data://library/data/c.taf")

    for source, user in (("pool", "pool"), ("pool/a.taf", "pool"), ("global/b.taf", "global"), ("data/c.taf", "data")):
        assert tags[user] in agent.refusal("move_library_file", source=source, target="elsewhere"), source
    # the pool does not search subfolders
    assert agent.call("move_library_file", source="pool/sub", target="sub") == "lib://sub"
    assert (library() / "sub").is_dir() and not (library() / "pool" / "sub").exists()

    (library() / "broken.tap").write_text("not a playlist")
    broken = known_tag(box, "1600dead500304e0")
    try:
        give_source(broken, "lib://broken.tap")
        assert "cannot be read" in agent.refusal("move_library_file", source="free.taf", target="moved.taf")
        assert (library() / "free.taf").exists()
        # a playlist that does not exist plays nothing
        give_source(broken, "lib://gone.tap")
        agent.call("move_library_file", source="free.taf", target="moved.taf")
    finally:
        give_source(broken, "")


def test_creating_a_folder_and_moving_an_unused_file(agent, audio):
    (library() / "loose.taf").write_bytes(audio)
    assert agent.call("create_library_folder", path="sorted") == "lib://sorted"
    assert agent.call("move_library_file", source="loose.taf", target="sorted/loose.taf") == "lib://sorted/loose.taf"
    assert [entry["name"] for entry in agent.call("browse_library", path="sorted")] == ["loose.taf"]
    # a repeated or mistyped move must not pass for done because the target is there
    again = agent.refusal("move_library_file", source="loose.taf", target="sorted/loose.taf")
    assert "not in the library" in again
    agent.refusal("create_library_folder", path="../outside")
    assert "inside the library" in agent.refusal("browse_library", path="../outside")


def test_the_next_new_tag_gets_the_file(agent, box, audio):
    agent.call("assign_next_new_tag", library_path="story.taf")
    status, _, body = box_reads(box, "1100dead500304e0")
    assert status == 200
    assert body == audio


def start_server(**env):
    """Starts the MCP server with a closed stdin: it either stops with a message or serves and exits."""
    return subprocess.run([sys.executable, str(SERVER)], env=environment(**env), stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=30)


def test_a_missing_operation_or_document_stops_the_start(tmp_path):
    api_dir = Path(SANDBOX) / "data" / "www" / "api"
    target = os.readlink(api_dir)
    spec = json.loads((api_dir / "openapi.json").read_text())
    del spec["paths"]["/api/fileMove"]
    api_dir.unlink()
    try:
        api_dir.mkdir()
        (api_dir / "openapi.json").write_text(json.dumps(spec))
        with_switch = start_server(write="1")
        assert with_switch.returncode == 1
        assert "does not describe the operations moveFile" in with_switch.stderr
        assert start_server().returncode == 0  # reading needs no moveFile
        (api_dir / "openapi.json").unlink()
        without = start_server()
        assert without.returncode == 1
        assert "does not serve /api/openapi.json" in without.stderr
    finally:
        shutil.rmtree(api_dir, ignore_errors=True)
        api_dir.symlink_to(target)


def log_in(password):
    status, text = http("POST", "/api/auth/login", json.dumps({"username": USER, "password": password}),
                        {"Content-Type": "application/json"})
    assert status == 200, text
    return {"Authorization": "Bearer " + json.loads(text)["token"], "Content-Type": "application/json"}


def drop_other_sessions(password):
    """The server keeps 64 sessions and drops the one that expires first, to one second."""
    time.sleep(1.1)  # so that every session below expires later than the MCP server's
    for _ in range(64):
        log_in(password)


@pytest.fixture
def login_required():
    credentials = json.dumps({"username": USER, "password": PASSWORD})
    assert http("POST", "/api/auth/users/create", credentials, {"Content-Type": "application/json"})[0] == 200
    assert http("POST", "/api/auth/enabled", '{"enabled": true}', {"Content-Type": "application/json"})[0] == 200
    current = {"password": PASSWORD}
    yield current
    admin = log_in(current["password"])
    assert http("POST", "/api/auth/enabled", '{"enabled": false}', admin)[0] == 200
    assert http("POST", "/api/auth/users/delete", json.dumps({"username": USER}), admin)[0] == 200


def test_login(login_required, box, audio):
    without = start_server()
    assert without.returncode == 1 and "TEDDYCLOUD_USER" in without.stderr
    wrong = start_server(TEDDYCLOUD_USER=USER, TEDDYCLOUD_PASSWORD="not-the-password")
    assert wrong.returncode == 1 and "refused the login" in wrong.stderr

    session = Agent(write="1", TEDDYCLOUD_USER=USER, TEDDYCLOUD_PASSWORD=PASSWORD)
    try:
        ruid = known_tag(box, "1200dead500304e0")
        assert session.call("assign_audio", ruid=ruid, library_path="story.taf")["tag"]["source"] == "lib://story.taf"
        drop_other_sessions(PASSWORD)
        assert session.call("list_boxes"), "the server did not log in again"
        admin = log_in(PASSWORD)  # the server's new session may have taken the slot of one above

        changed = json.dumps({"username": USER, "password": "second-password-2"})
        assert http("POST", "/api/auth/users/updatePassword", changed, admin)[0] == 200
        login_required["password"] = "second-password-2"
        drop_other_sessions("second-password-2")
        for _ in range(6):
            assert "refused the login" in session.refusal("list_boxes")
        log_in("second-password-2")  # five refused logins would have locked this address
    finally:
        session.close()
