# Open Notion dependency audit

## Vendored Git sources

| Path                         | Upstream                      | Consumer                              | Primary license |
| ---------------------------- | ----------------------------- | ------------------------------------- | --------------- |
| `vendor/infi.clickhouse_orm` | `PostHog/infi.clickhouse_orm` | uv runtime dependency                 | BSD-3-Clause    |
| `vendor/uWebSockets.js`      | `uNetworking/uWebSockets.js`  | Node ingestion and WebSocket services | Apache-2.0      |
| `vendor/pytest-split`        | `PostHog/pytest-split`        | uv development test group             | MIT             |
| `vendor/axum-test-helper`    | `posthog/axum-test-helper`    | Rust capture tests                    | MIT             |
| `vendor/antlr4`              | `antlr/antlr4`                | HogQL CMake build                     | BSD-3-Clause    |
| `vendor/whisper.cpp`         | `ggml-org/whisper.cpp`        | Sandbox image's `whisper-cli` build   | MIT             |

[VERSIONS.lock](VERSIONS.lock) records the approved pins, resolved commits, and license file paths. The copies contain the upstream tracked files, including the native Node binaries published by uWebSockets.js and the upstream test fixtures. Each tagged source was resolved to its commit before export. The vendor tree uses ordinary Git files.

## Registry dependencies

The linked manifests list direct packages and the lockfiles enumerate resolved transitive packages and integrity metadata.

| Ecosystem  | Registry and package examples                                                                                          | Inventory                                                                                                                                                                           |
| ---------- | ---------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Python     | PyPI and the PyTorch CPU index. Examples include `django`, `psycopg`, `posthoganalytics`, `hogql-parser`, and `torch`. | [pyproject.toml](pyproject.toml), [uv.lock](uv.lock)                                                                                                                                |
| JavaScript | npm. Examples include `react`, `posthog-js`, `posthog-node`, `ultimate-express`, and `node-rdkafka`.                   | [Workspace manifest](pnpm-workspace.yaml), [pnpm-lock.yaml](pnpm-lock.yaml), [desktop lockfile](products/desktop/pnpm-lock.yaml), [mobile lockfile](products/mobile/pnpm-lock.yaml) |
| Rust       | crates.io. Examples include `axum`, `tokio`, `reqwest`, and `rdkafka`.                                                 | [Rust workspace](rust/Cargo.toml), [Cargo.lock](rust/Cargo.lock)                                                                                                                    |
| Go         | Go module proxy and checksum database. Examples include `posthog-go/v2` and `confluent-kafka-go/v2`.                   | [Installer go.sum](bin/hobby-installer/go.sum), [Livestream go.sum](livestream/go.sum)                                                                                              |

## External endpoints

| When                               | Endpoints and purpose                                                                                                                                                                                                                                                                                                                                                      |
| ---------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Dependency installation            | `pypi.org`, `files.pythonhosted.org`, `download.pytorch.org`, `registry.npmjs.org`, `index.crates.io`, `static.crates.io`, `proxy.golang.org` and its `storage.googleapis.com` download host, and `sum.golang.org`. The Node image uses the signed `packages.confluent.io` APT repository for librdkafka.                                                                  |
| Container build and infrastructure | Docker Hub, GHCR, Quay, and MCR supply base and infrastructure images. Debian and Ubuntu mirrors supply OS packages. The default ClickHouse image is the PostHog-maintained ClickHouse distribution.                                                                                                                                                                       |
| Web image artifacts                | `mmdbcdn.posthog.net` supplies GeoLite2. `openaipublic.blob.core.windows.net` supplies tokenizer data.                                                                                                                                                                                                                                                                     |
| Specialized builds                 | The sandbox image still fetches the pinned Whisper model from Hugging Face, FFmpeg from `ffmpeg.org`, Git from `kernel.org`, Node packages from NodeSource, and GitHub release artifacts for tools and the published agent. The legacy Python HogQL wheel build has a distinct ANTLR runtime package and uses Homebrew or the pinned ANTLR runtime archive.                |
| Self-hosted runtime defaults       | Application analytics opt out through `OPT_OUT_CAPTURE`. `BILLING_SERVICE_URL` is empty by default and the installer analytics client is disabled. Containers communicate with their local databases, queues, and object storage.                                                                                                                                          |
| Optional runtime and CI            | Configured TLS certificate authorities, OIDC providers, webhooks, SMTP, AI APIs, data sources, and remote object storage may require egress. The PostHog cloud billing endpoint is used by cloud deployments or when explicitly configured. Upstream analytics destinations and authenticated CI symbol uploads remain available to workflows that explicitly enable them. |

See [the hobby Compose file](docker-compose.hobby.yml) and [the base Compose file](docker-compose.base.yml) for the container images and service connections.
