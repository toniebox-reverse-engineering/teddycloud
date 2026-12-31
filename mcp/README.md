# TeddyCloud MCP server

Lets an AI agent that speaks the [Model Context Protocol](https://modelcontextprotocol.io/) (MCP), such as
Claude Desktop or Claude Code, do everyday TeddyCloud jobs: find tags, put audio on them, set a box's volume.
It runs on the agent's computer and talks to the agent over stdio. TeddyCloud itself is not changed.

## Requirements

- Python 3.11 or later.
- A TeddyCloud that serves `/api/openapi.json`: the `develop` branch, or a release newer than 0.7.1.
  The MCP server reads it at start and stops with a message if an operation it needs is missing.

## Setup

In a clone of this repository:

```bash
python3 -m venv mcp/.venv
mcp/.venv/bin/pip install -r mcp/requirements.txt
```

Then tell your MCP client to start it, with absolute paths. For Claude Code:

```bash
claude mcp add teddycloud -e TEDDYCLOUD_URL=http://teddycloud.local -- \
  /path/to/teddycloud/mcp/.venv/bin/python /path/to/teddycloud/mcp/teddycloud_mcp.py
```

For Claude Desktop and other clients that use a JSON configuration:

```json
{
  "mcpServers": {
    "teddycloud": {
      "command": "/path/to/teddycloud/mcp/.venv/bin/python",
      "args": ["/path/to/teddycloud/mcp/teddycloud_mcp.py"],
      "env": { "TEDDYCLOUD_URL": "http://teddycloud.local" }
    }
  }
}
```

On Windows the interpreter is `mcp\.venv\Scripts\python.exe`.

| Variable | Meaning |
|----------|---------|
| `TEDDYCLOUD_URL` | Address of the web interface. Default `http://localhost`. |
| `TEDDYCLOUD_USER`, `TEDDYCLOUD_PASSWORD` | Needed when the web UI login is on. |
| `TEDDYCLOUD_MCP_WRITE` | `1` adds the tools that change something. Off otherwise. |

After a refused login the MCP server does not try again, because TeddyCloud locks an address after five
failures. Correct the values and restart it. Over plain `http` the password crosses your network unencrypted.

## Tools

Always there:

| Tool | Does |
|------|------|
| `list_boxes` | Boxes, and the tag on each if the box reports it |
| `list_tags`, `get_tag` | Find tags, read one |
| `browse_library` | List a library folder |
| `search_tonies` | Search the Tonies database |
| `get_box_settings` | A box's volume limits, LED and slap settings |
| `server_status` | The server's counters |

Only with `TEDDYCLOUD_MCP_WRITE=1`:

| Tool | Does |
|------|------|
| `assign_audio` | Make a known tag play a library file |
| `assign_next_new_tag` | Give a library file to the next tag without audio that a box asks for: new, known but empty, or an original Tonie not stored yet. Place no other such tag first |
| `change_box_settings` | Volume limits, LED and slap settings of one box |
| `encode_audio` | Turn library audio files into one TAF file |
| `save_custom_tonie` | Title and picture of a self-made Tonie |
| `move_library_file` | Move or rename, refused while a tag plays the file |
| `create_library_folder` | Create a folder |

There are no tools to delete files, manage users or the login, handle certificates or firmware, stop or
restart the server, or change other settings.

## Limits

- Every TeddyCloud login has full rights, and the login is off by default. The switch limits the MCP tools,
  not the agent: an agent that can run commands on your network can still call TeddyCloud directly.
- `assign_audio` also sets the tag to `nocloud`, so it no longer fetches audio from the manufacturer's cloud.
  The answer holds the old values. To give a tag back its cloud audio, use the web interface.
- Box settings reach a box at its next check-in, not at once.

## Tests

`tests/py/test_mcp_server.py` starts the MCP server against a throwaway TeddyCloud and a simulated box.
It is skipped when the requirements are not installed for the test's Python.

```bash
pip install -r mcp/requirements.txt
make test_py TESTS=mcp_server
```
