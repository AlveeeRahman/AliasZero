# Node example

A contact form backend in plain `node:http` (`server.mjs`) and in Express (`express-server.mjs`), using `@aliaszero/client/node` from [`clients/js`](../../clients/js).

The client is linked by path, so build it first. Building and testing need Node 22.22.2 or newer (the version in `.nvmrc` at the repository root). The built example runs on Node 20.3 or newer.

```
(cd ../../clients/js && npm ci && npm run build)
npm ci
npm test
```

The end to end tests skip unless `ALIASZERO_DEV_URL` points at a running dev server, as in [`examples/django_site/README.md`](../django_site/README.md).

To run it, set `ALIASZERO_ENDPOINT`, `ALIASZERO_SECRET` and `ALIASZERO_SUPPORT_ADDRESS` (see `config.mjs`), then `npm start` or `npm run start:express`.
