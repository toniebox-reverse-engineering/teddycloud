# JSON store API

A place on the server for data of the web UI and of plugins, e.g. their
settings. Every browser that uses this TeddyCloud gets the same data. The server
does not look into it.

- `GET /api/jsonStore/<name>` returns the document, or `404` if there is none.
- `POST /api/jsonStore/<name>` saves the request body, any valid JSON up to
  1 MiB. It replaces the whole document. `null` deletes it.

`<name>` has up to 64 letters, digits, `-`, `_` and `.`, and does not start with
a `.`. Plugins should use `plugin.<name of the plugin>`, so they do not overwrite
each other's data.

Errors are answered with a status of 400 or more and a text.

The documents are saved as `jsonStore/<name>.json` in the config directory. They
are not protected from other plugins or users of the web UI, so do not save
passwords there.

## Example

```js
const url = "/api/jsonStore/plugin.kids-ui";

await fetch(url, { method: "POST", body: JSON.stringify({ iconSize: "big" }) });

const response = await fetch(url);
const settings = response.ok ? await response.json() : {};
```
