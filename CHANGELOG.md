# Changelog

## 0.1.1 - 2026-12-10

### Security
- Hard-blocked all file writes and edits targeting `.git` internal metadata and hooks (`**/.git/**`) to prevent privilege escalation from `workspace-write` mode.
- Switched Unix shell tool execution to non-login `bash -c`, scrubbed sensitive host environment variables (`WALDO_*`, `*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `*_API_KEY`), and expanded destructive command detection.
- Enforced `0600` private permissions across `audit.jsonl` (including `.1` rotated logs), `waldo init` output, and `/tmp` shell overflow files (`create_new`), with automatic `Drop` cleanup via `OverflowFilePool`.
- Added sliding-window rate limiting on `/mcp` and `/oauth/*`, bounded OAuth pending/token/dynamic-client capacities, attached anti-clickjacking headers (`X-Frame-Options: DENY`, `CSP: frame-ancestors 'none'`), hardened `X-Forwarded-Host` resolution, and redacted tool/posture details on unauthenticated `GET /health`.
- Fixed `McpDispatcher` tool permission pre-check to reject unauthorized client tool calls immediately with JSON-RPC `-32602`.

### Compliance
- Added root MIT `LICENSE` and included it across Linux `.tar.gz`, macOS `Waldo.app`, and Windows `.zip` release bundles.
- Aligned with MCP `2025-06-18` Streamable HTTP specification: enforced RFC 8707 `resource` audience binding on Bearer access tokens, `Origin` DNS-rebinding protection, `MCP-Protocol-Version` header validation, batch `initialize` session creation, and authenticated `client_id` workspace fallback for stateless cloud MCP gateways.
- Aligned OAuth 2.1 / RFC 6749 / RFC 7636 error handling: validated `client_id` and `redirect_uri` prior to `302` protocol error redirects, returned `401 Unauthorized` (with `WWW-Authenticate` on Basic auth) for `invalid_client`, added URL percent-decoding for HTTP Basic credentials, and enforced RFC 7636 unreserved PKCE `code_verifier` characters.
- Added automatic credential redaction (`redact_secrets`) and configurable file size rotation (`max_log_size_mb`, default `16` MB) with `.1` tail-read fallback for `audit.jsonl`.

### Performance
- Debounced `secrets.json` persistence (`250ms`) onto background `spawn_blocking` threads in both CPUI desktop and headless modes, eliminating synchronous `fsync` stalls on the UI render thread.
- Switched `OAuthService::snapshot()` to a shared read-lock fast path with `30s` amortized expiration pruning, and cached workspace `.git` root checks (`5s` atomic TTL).
- Replaced full-file `edit` diffing with $O(1)$ 3-line windowed Unified Diff hunks, eliminated `grep` global mutex contention via bounded-thread MPSC channels, sorted `find` candidates prior to `limit` truncation, parallelized read-only JSON-RPC batches, and cached GUI activity log filter indices.
- Added Retina 2x desktop console screenshots (`docs/screenshots/`), reproducible offscreen screenshot generation, and updated documentation in `README.md`.

## 0.1.0 - 2026-12-10

- Initial public release of Waldo: Rust + CPUI cross-platform remote-to-local MCP gateway with zero-static-secret OAuth 2.1 + PKCE local device approval, multi-workspace isolation, `pi-agent`-inspired core toolset, and structured JSONL audit logging.
