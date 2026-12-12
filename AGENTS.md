# AGENTS.md

lmcloud defines one provider-neutral lmcode schema for cloud services (object storage, queue, tables, functions, permissions, user pools). It is implemented by the lmaws, lmazure, lmgcp and lmoci hosts and tested against the local emulators awssim, azuresim, gcpsim and ocisim. Hosts are Go, built on `lmctl-ai/lmcode-go`.

## Relationships

```repo-map
repo: lmctl-ai/lmcloud
depends_on: lmctl-ai/lmcode-go
dependents: lmctl-ai/lmaws, lmctl-ai/lmazure, lmctl-ai/lmgcp, lmctl-ai/lmoci
```

## Start here

Read [durable-memory/index.md](durable-memory/index.md) first (design and conformance chapters per service, sim rules, roadmap), then README.md.

## Build and test

- `go test ./...` covers `hostkit/` (shared Go helper library for hosts).
- `tests/run-conformance.sh` runs the conformance programs in `tests/conformance/` against a schema in `schema/` using an lmscript binary (`LMSCRIPT_BIN`); capabilities are in `tests/capabilities.conf`.
- `scripts/sync-sdk.sh` refreshes the pinned SDK (`sdk.lock`); `scripts/embed-schema.py` embeds the schema.
- Live-cloud tests must follow durable-memory/14-live-safety.md.

## Rules for agents

- Read the durable memory first, then README.md.
- Never commit or print secrets, tokens or credentials.
- Do not edit pinned or vendored files by hand (`*.lock`, vendored SDK/suite copies); refresh them with the repo's sync scripts.
- Do not touch CI workflows unless the task is about CI. Never force-push.
- Keep documentation Markdown only, one h1 per file, no emoji, no transcripts.
