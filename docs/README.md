# Documentation

- [Architecture](./architecture.md) — how the server is put together: startup,
  HTTP(S) listeners and routing, the Tonie/TAF content model, the Toniebox
  protocol, MQTT/Home Assistant, settings, and directory layout.
- [Box HTTPS certificate selection](./box-https-sni.md) — how the box-facing
  HTTPS listener picks a TB1 vs. TB2 certificate.
- [Web radio streaming](./webradio-streaming.md) — how a stream tag is served
  and its tuning settings.
- [Random pool](./random-pool.md) - a tag that plays a random TAF of a folder
  or list.
- [Custom Tonies API](./api/custom-tonies.md) — the `/api/toniesCustomJson*`
  endpoints.
- [OpenAPI specification](../contrib/data/www/api/openapi.json) — every `/api`
  route in one OpenAPI 3.1 document; the server serves it at `/api/openapi.json`.
- [JSON store API](./api/json-store.md) — `/api/jsonStore/<name>`, where the web
  UI and plugins can keep their own data.

For end-user setup instructions, see the
[project documentation site](https://toniebox-reverse-engineering.github.io/docs/tools/teddycloud/)
linked from the main [README](../README.md).
