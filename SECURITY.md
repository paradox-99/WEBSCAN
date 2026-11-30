# Security policy

## Reporting a vulnerability

Please do not open a public issue. Use **Report a vulnerability** under this repository's
**Security** tab on GitHub. Include what an attacker can do, how to reproduce it and the
commit you tested.

Only the latest commit on `main` is supported.

## What WEBSCAN is designed for

One person running it on their own machine. It has no accounts or authentication, and by
design it reads folders on that machine, writes patches to files there and spends the
configured API keys.

It listens on `127.0.0.1`, refuses requests that name another host and refuses changes
requested by other websites. Exposing it to a network (`WEBSCAN_HOST`, a reverse proxy,
port forwarding) removes the assumption everything else rests on, and is not supported.

Worth reporting: a way for a website, an uploaded file or a scanned project to read or
write files, run commands, steal API keys or bypass those checks. Symlinks inside a scanned
folder that lead outside it are not followed.

## Data that leaves your machine

- Source code, to the model provider you choose (not with a local Ollama model).
- Package names and versions, to api.osv.dev (the dependency check).
- A request for rules, to the Semgrep registry.
- Your API key, to its provider, to list the models it can use.
