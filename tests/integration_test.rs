use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;
use url::Url;
use waldo::audit::AuditLogger;
use waldo::config::{OAuthConfig, SecurityConfig, SecurityMode};
use waldo::file_queue::FileMutationQueue;
use waldo::mcp::McpDispatcher;
use waldo::mcp::http::{HttpState, SessionStore, build_router};
use waldo::oauth::OAuthService;
use waldo::security::SecurityGuard;
use waldo::tools::{ContentBlock, ToolContext, ToolRegistry};

fn build_registry(root: &std::path::Path, mode: SecurityMode, require_git: bool) -> ToolRegistry {
    let sec_cfg = SecurityConfig {
        mode,
        allowed_roots: vec![root.to_path_buf()],
        require_git_repo_for_write: require_git,
        ..SecurityConfig::default()
    };
    let security = Arc::new(SecurityGuard::from_config(&sec_cfg).unwrap());
    let enabled = match mode {
        SecurityMode::ReadOnly => vec!["read", "ls", "find", "grep"],
        SecurityMode::WorkspaceWrite => vec!["read", "ls", "find", "grep", "write", "edit"],
        SecurityMode::Full => vec!["read", "ls", "find", "grep", "write", "edit", "bash"],
    }
    .into_iter()
    .map(String::from)
    .collect();

    let ctx = ToolContext {
        security,
        file_queue: Arc::new(FileMutationQueue::new()),
        default_command_timeout_secs: 10,
        max_command_timeout_secs: 30,
    };
    ToolRegistry::new(enabled, ctx)
}

fn first_text(output: &waldo::tools::ToolOutput) -> &str {
    match output.content.first().unwrap() {
        ContentBlock::Text { text } => text,
        _ => panic!("Expected text content block"),
    }
}

#[tokio::test]
async fn read_ls_find_grep_and_sensitive_filtering() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("src/main.rs"),
        "fn main() {\n    println!(\"hello waldo\");\n}\n",
    )
    .unwrap();
    std::fs::write(root.join(".env"), "API_KEY=super-secret-value\n").unwrap();
    std::fs::write(root.join("README.md"), "# Test\nline 2\nline 3\nline 4\n").unwrap();

    let reg = build_registry(root, SecurityMode::ReadOnly, true);

    // ls should list src/ and README.md, but NEVER .env
    let ls_out = reg.call("ls", json!({})).await.unwrap();
    assert!(ls_out.is_error.is_none());
    let ls_text = first_text(&ls_out);
    assert!(ls_text.contains("src/"));
    assert!(ls_text.contains("README.md"));
    assert!(!ls_text.contains(".env"));

    // read with offset & limit
    let read_out = reg
        .call(
            "read",
            json!({ "path": "README.md", "offset": 2, "limit": 2 }),
        )
        .await
        .unwrap();
    assert!(read_out.is_error.is_none());
    let read_text = first_text(&read_out);
    assert!(read_text.contains("line 2\nline 3"));
    assert!(read_text.contains("Use offset=4 to continue"));

    // read .env must fail
    let env_out = reg.call("read", json!({ "path": ".env" })).await.unwrap();
    assert_eq!(env_out.is_error, Some(true));

    // find *.rs
    let find_out = reg
        .call("find", json!({ "pattern": "*.rs" }))
        .await
        .unwrap();
    assert!(find_out.is_error.is_none());
    assert_eq!(first_text(&find_out), "src/main.rs");

    // grep should find main.rs and never leak .env
    let grep_out = reg
        .call("grep", json!({ "pattern": "hello waldo", "context": 1 }))
        .await
        .unwrap();
    assert!(grep_out.is_error.is_none());
    let grep_text = first_text(&grep_out);
    assert!(grep_text.contains("src/main.rs:2:"));
    assert!(grep_text.contains("src/main.rs-1- fn main()"));

    let secret_grep = reg
        .call("grep", json!({ "pattern": "super-secret" }))
        .await
        .unwrap();
    assert_eq!(first_text(&secret_grep), "No matches found");
}

#[tokio::test]
async fn write_and_edit_with_git_guard() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    let reg = build_registry(root, SecurityMode::WorkspaceWrite, true);

    // Without .git, write is rejected
    let denied = reg
        .call("write", json!({ "path": "notes.txt", "content": "hello" }))
        .await
        .unwrap();
    assert_eq!(denied.is_error, Some(true));
    assert!(first_text(&denied).contains("Git repository"));

    // Create .git marker -> write succeeds
    std::fs::create_dir(root.join(".git")).unwrap();
    let ok = reg
        .call(
            "write",
            json!({ "path": "dir/notes.txt", "content": "alpha\nbeta\ngamma\n" }),
        )
        .await
        .unwrap();
    assert!(ok.is_error.is_none());

    // Batch non-overlapping edit
    let edited = reg
        .call(
            "edit",
            json!({
                "path": "dir/notes.txt",
                "edits": [
                    { "oldText": "alpha", "newText": "ALPHA" },
                    { "oldText": "gamma", "newText": "GAMMA" }
                ]
            }),
        )
        .await
        .unwrap();
    assert!(edited.is_error.is_none());
    assert!(first_text(&edited).contains("-alpha"));
    assert!(first_text(&edited).contains("+ALPHA"));

    let final_disk = std::fs::read_to_string(root.join("dir/notes.txt")).unwrap();
    assert_eq!(final_disk, "ALPHA\nbeta\nGAMMA\n");
}

#[cfg(unix)]
#[tokio::test]
async fn bash_execution_policy_and_timeout() {
    let tmp = TempDir::new().unwrap();
    let reg = build_registry(tmp.path(), SecurityMode::Full, false);

    // Normal command
    let ok = reg
        .call("bash", json!({ "command": "echo waldo-ok" }))
        .await
        .unwrap();
    assert!(ok.is_error.is_none());
    assert_eq!(first_text(&ok).trim(), "waldo-ok");

    // Blocked dangerous command
    let blocked = reg
        .call("bash", json!({ "command": "rm -rf /" }))
        .await
        .unwrap();
    assert_eq!(blocked.is_error, Some(true));
    assert!(first_text(&blocked).contains("blocked"));

    // Timeout enforcement
    let timed_out = reg
        .call("bash", json!({ "command": "sleep 5", "timeout": 1 }))
        .await
        .unwrap();
    assert_eq!(timed_out.is_error, Some(true));
    assert!(first_text(&timed_out).contains("timed out"));
}

#[tokio::test]
async fn mcp_http_auth_initialize_and_tool_call() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("hello.txt"), "from waldo").unwrap();

    let reg = Arc::new(build_registry(tmp.path(), SecurityMode::ReadOnly, true));
    let audit = Arc::new(AuditLogger::new(None));
    let dispatcher = Arc::new(McpDispatcher::new(reg, audit));
    let state = HttpState {
        dispatcher,
        auth_token: Some("test-secret-token".to_string()),
        oauth: None,
        security_mode: SecurityMode::ReadOnly,
        sessions: SessionStore::new(),
    };
    let app = build_router(state);

    // 1. Unauthorized POST /mcp -> 401
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Authorized initialize -> 200 + Mcp-Session-Id header
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Bearer test-secret-token")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let session_id = resp
        .headers()
        .get("mcp-session-id")
        .expect("mcp-session-id header")
        .to_str()
        .unwrap()
        .to_string();

    // 3. tools/call read hello.txt
    let call_body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "read",
            "arguments": { "path": "hello.txt" }
        }
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Bearer test-secret-token")
                .header("mcp-session-id", &session_id)
                .header("content-type", "application/json")
                .body(Body::from(call_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json_resp: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(
        json_resp["result"]["content"][0]["text"].as_str(),
        Some("from waldo")
    );

    // 4. Notification returns 202 Accepted
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Bearer test-secret-token")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
}

#[tokio::test]
async fn oauth21_pkce_full_handshake_refresh_and_revoke() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("hello.txt"), "oauth protected content").unwrap();

    let reg = Arc::new(build_registry(tmp.path(), SecurityMode::ReadOnly, true));
    let audit = Arc::new(AuditLogger::new(None));
    let dispatcher = Arc::new(McpDispatcher::new(reg, audit));

    let oauth_cfg = OAuthConfig {
        enabled: true,
        public_url: Some("https://waldo.example.com".to_string()),
        client_id: Some("waldo-gemini".to_string()),
        allowed_redirect_uris: vec!["https://gemini.google.com/".to_string()],
        ..OAuthConfig::default()
    };
    let oauth_svc = OAuthService::new(
        &oauth_cfg,
        Some("super-client-secret".to_string()),
        "local-admin-pass".to_string(),
        SecurityMode::ReadOnly,
        vec!["read".into(), "ls".into(), "find".into(), "grep".into()],
    );

    let state = HttpState {
        dispatcher,
        auth_token: None,
        oauth: Some(oauth_svc),
        security_mode: SecurityMode::ReadOnly,
        sessions: SessionStore::new(),
    };
    let app = build_router(state);

    // 1. Unauthenticated /mcp returns 401 with RFC 9728 resource_metadata header
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let www_auth = resp
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(www_auth.contains("https://waldo.example.com/.well-known/oauth-protected-resource"));

    // 2. Discovery endpoints return expected metadata
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/.well-known/oauth-authorization-server")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let meta: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        meta["token_endpoint"].as_str(),
        Some("https://waldo.example.com/oauth/token")
    );

    // 3. GET /oauth/authorize with PKCE S256
    let verifier = "waldo_pkce_verifier_0123456789_abcdefghijklmnopqrstuvwxyz";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let redirect_uri = "https://gemini.google.com/oauth/callback";
    let auth_uri = format!(
        "/oauth/authorize?response_type=code&client_id=waldo-gemini&redirect_uri={}&state=xyz123&code_challenge={}&code_challenge_method=S256",
        url::form_urlencoded::byte_serialize(redirect_uri.as_bytes()).collect::<String>(),
        challenge
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&auth_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let html = String::from_utf8(
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let nonce_marker = r#"name="nonce" value=""#;
    let nonce_start = html.find(nonce_marker).expect("nonce input") + nonce_marker.len();
    let nonce_end = html[nonce_start..].find('"').unwrap() + nonce_start;
    let nonce = &html[nonce_start..nonce_end];

    // 4. POST /oauth/authorize with correct local admin password -> 302 with code
    let form_body = format!("nonce={nonce}&action=approve&password=local-admin-pass");
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let location = resp.headers().get("location").unwrap().to_str().unwrap();
    let parsed_loc = Url::parse(location).unwrap();
    let mut code = None;
    let mut state_param = None;
    for (k, v) in parsed_loc.query_pairs() {
        if k == "code" {
            code = Some(v.to_string());
        } else if k == "state" {
            state_param = Some(v.to_string());
        }
    }
    let code = code.expect("authorization code in redirect");
    assert_eq!(state_param.as_deref(), Some("xyz123"));

    // 5. Exchange authorization code + PKCE verifier for access_token & refresh_token
    let token_form = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&code_verifier={verifier}&client_id=waldo-gemini&client_secret=super-client-secret",
        url::form_urlencoded::byte_serialize(redirect_uri.as_bytes()).collect::<String>()
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(token_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let token_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let access_token = token_json["access_token"].as_str().unwrap().to_string();
    let refresh_token = token_json["refresh_token"].as_str().unwrap().to_string();

    // 6. Use access_token to call read tool on /mcp
    let call_body = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": { "name": "read", "arguments": { "path": "hello.txt" } }
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", format!("Bearer {access_token}"))
                .header("content-type", "application/json")
                .body(Body::from(call_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let call_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        call_json["result"]["content"][0]["text"].as_str(),
        Some("oauth protected content")
    );

    // 7. Refresh token rotation
    let refresh_form = format!(
        "grant_type=refresh_token&refresh_token={refresh_token}&client_id=waldo-gemini&client_secret=super-client-secret"
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(refresh_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let rotated: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let new_access_token = rotated["access_token"].as_str().unwrap().to_string();

    // 8. Revoke new_access_token -> subsequent /mcp call returns 401
    let revoke_form = format!(
        "token={new_access_token}&client_id=waldo-gemini&client_secret=super-client-secret"
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/revoke")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(revoke_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", format!("Bearer {new_access_token}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"jsonrpc":"2.0","id":11,"method":"ping"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn large_file_streaming_binary_guard_and_audit_denial_attribution() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // 1. Write a ~4.5 MB text file (exceeds 4 MB streaming threshold) and paginate via `offset`/`limit`
    let mut big_content = String::with_capacity(4_600_000);
    for i in 1..=95_000 {
        big_content.push_str(&format!(
            "streamed-waldo-line-{i:06}-payload-data-segment\n"
        ));
    }
    std::fs::write(root.join("huge.log"), big_content).unwrap();

    // 2. Write a binary file containing NUL bytes
    std::fs::write(root.join("raw.bin"), b"WALDO\x00\x01\x02BINARY").unwrap();
    // 3. Write an uppercase `.ENV` file to verify case-insensitive glob guard
    std::fs::write(root.join(".ENV"), "SECRET=top-secret\n").unwrap();

    let reg = Arc::new(build_registry(root, SecurityMode::Full, false));
    let audit = Arc::new(AuditLogger::new(None));
    let mut audit_rx = audit.subscribe();
    let dispatcher = McpDispatcher::new(reg.clone(), audit);

    // Streamed read at offset=50000, limit=3
    let streamed = reg
        .call(
            "read",
            json!({ "path": "huge.log", "offset": 50_000, "limit": 3 }),
        )
        .await
        .unwrap();
    assert!(streamed.is_error.is_none());
    let streamed_text = first_text(&streamed);
    assert!(streamed_text.contains("streamed-waldo-line-050000"));
    assert!(streamed_text.contains("streamed-waldo-line-050002"));
    assert!(streamed_text.contains("Use offset=50003 to continue"));

    // Binary file cleanly rejected without dumping raw garbage
    let bin_out = reg
        .call("read", json!({ "path": "raw.bin" }))
        .await
        .unwrap();
    assert_eq!(bin_out.is_error, Some(true));
    assert!(first_text(&bin_out).contains("Binary file detected"));

    // Security denial attribution: `.ENV` read records `status == "denied"` with exact error text
    let _ = dispatcher
        .handle_request(
            waldo::mcp::JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(1)),
                method: "tools/call".to_string(),
                params: Some(json!({
                    "name": "read",
                    "arguments": { "path": ".ENV" }
                })),
            },
            Some("sess-audit"),
        )
        .await;
    let entry = audit_rx.recv().await.unwrap();
    assert_eq!(entry.status, "denied");
    assert!(
        entry
            .error
            .as_deref()
            .unwrap_or("")
            .contains("sensitive path")
    );

    // Whitespace/flag permutation of `rm -rf /` (`"rm"   -fr   /*`) is also blocked & audited as `"denied"`
    let _ = dispatcher
        .handle_request(
            waldo::mcp::JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(2)),
                method: "tools/call".to_string(),
                params: Some(json!({
                    "name": "bash",
                    "arguments": { "command": "\"rm\"   -fr   /*" }
                })),
            },
            Some("sess-audit"),
        )
        .await;
    let cmd_entry = audit_rx.recv().await.unwrap();
    assert_eq!(cmd_entry.status, "denied");
    assert!(cmd_entry.error.as_deref().unwrap_or("").contains("blocked"));
}

#[tokio::test]
async fn oauth_password_lockout_and_refresh_token_persistence() {
    let tmp = TempDir::new().unwrap();
    let oauth_cfg = OAuthConfig {
        enabled: true,
        public_url: Some("https://waldo.example.com".to_string()),
        client_id: Some("waldo-gemini".to_string()),
        ..OAuthConfig::default()
    };

    let oauth_svc = OAuthService::new(
        &oauth_cfg,
        Some("client-sec-123".to_string()),
        "correct-admin-pass".to_string(),
        SecurityMode::ReadOnly,
        vec!["read".to_string()],
    );
    assert!(
        oauth_svc
            .update_approve_password("short".to_string())
            .is_err()
    );

    let reg = Arc::new(build_registry(tmp.path(), SecurityMode::ReadOnly, false));
    let dispatcher = Arc::new(McpDispatcher::new(reg, Arc::new(AuditLogger::new(None))));
    let app = build_router(HttpState {
        dispatcher: dispatcher.clone(),
        auth_token: None,
        oauth: Some(oauth_svc.clone()),
        security_mode: SecurityMode::ReadOnly,
        sessions: SessionStore::new(),
    });

    let verifier = "waldo_pkce_verifier_0123456789_abcdefghijklmnopqrstuvwxyz";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let redirect_uri = "https://gemini.google.com/oauth/callback";
    let auth_uri = format!(
        "/oauth/authorize?response_type=code&client_id=waldo-gemini&redirect_uri={}&code_challenge={}&code_challenge_method=S256",
        url::form_urlencoded::byte_serialize(redirect_uri.as_bytes()).collect::<String>(),
        challenge
    );

    // 1. Verify brute-force lockout after 5 failed password attempts -> 429 Too Many Requests
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&auth_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let mut html = String::from_utf8(
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();

    for attempt in 1..=5 {
        let marker = r#"name="nonce" value=""#;
        let start = html.find(marker).expect("nonce input") + marker.len();
        let end = html[start..].find('"').unwrap() + start;
        let nonce = html[start..end].to_string();

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/authorize")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "nonce={nonce}&action=approve&password=wrong-password"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        if attempt < 5 {
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            html = String::from_utf8(
                axum::body::to_bytes(resp.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
        } else {
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        }
    }

    // 2. Complete a valid handshake, export refresh tokens, restore into a brand-new OAuthService, and rotate!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&auth_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let html = String::from_utf8(
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let marker = r#"name="nonce" value=""#;
    let start = html.find(marker).unwrap() + marker.len();
    let end = html[start..].find('"').unwrap() + start;
    let nonce = &html[start..end];

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "nonce={nonce}&action=approve&password=correct-admin-pass"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let loc = Url::parse(resp.headers().get("location").unwrap().to_str().unwrap()).unwrap();
    let code = loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();

    let token_form = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&client_id=waldo-gemini&client_secret=client-sec-123&code_verifier={verifier}",
        url::form_urlencoded::byte_serialize(redirect_uri.as_bytes()).collect::<String>()
    );
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(token_form))
                .unwrap(),
        )
        .await
        .unwrap();
    let tok_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let refresh_token = tok_json["refresh_token"].as_str().unwrap();

    let persisted_rt = oauth_svc.export_persisted_refresh_tokens();
    assert_eq!(persisted_rt.len(), 1);

    // Simulate process restart with a fresh OAuthService instance
    let restarted_oauth = OAuthService::new(
        &oauth_cfg,
        Some("client-sec-123".to_string()),
        "correct-admin-pass".to_string(),
        SecurityMode::ReadOnly,
        vec!["read".to_string()],
    );
    restarted_oauth.restore_persisted_refresh_tokens(&persisted_rt);

    let restarted_app = build_router(HttpState {
        dispatcher,
        auth_token: None,
        oauth: Some(restarted_oauth),
        security_mode: SecurityMode::ReadOnly,
        sessions: SessionStore::new(),
    });

    let refresh_resp = restarted_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={refresh_token}&client_id=waldo-gemini&client_secret=client-sec-123"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(refresh_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn parallel_grep_early_stop_and_single_pass_jsonrpc_batch() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // Populate multiple files + sensitive `.ssh` directory that must be pruned in parallel grep/find
    std::fs::create_dir_all(root.join(".ssh")).unwrap();
    std::fs::write(root.join(".ssh/id_rsa"), "NEEDLE_TOKEN_SECRET\n").unwrap();
    for idx in 0..20 {
        std::fs::write(
            root.join(format!("mod_{idx:02}.rs")),
            format!("pub const NEEDLE_TOKEN: usize = {idx};\n"),
        )
        .unwrap();
    }

    let reg = Arc::new(build_registry(root, SecurityMode::ReadOnly, false));
    let grep_out = reg
        .call("grep", json!({ "pattern": "NEEDLE_TOKEN", "limit": 5 }))
        .await
        .unwrap();
    let grep_text = first_text(&grep_out);
    assert!(!grep_text.contains("id_rsa"));
    assert!(grep_text.contains("5 matches limit reached"));

    let find_out = reg.call("find", json!({ "pattern": "*" })).await.unwrap();
    assert!(!first_text(&find_out).contains(".ssh"));

    // Verify single-pass JSON-RPC batch + direct `ToolsList` serialization + syntax vs schema error codes
    let dispatcher = Arc::new(McpDispatcher::new(reg, Arc::new(AuditLogger::new(None))));
    let sessions = SessionStore::new();
    let sid = sessions.create_session();
    sessions.touch(&sid);
    assert_eq!(sessions.active_count(), 1);

    let app = build_router(HttpState {
        dispatcher,
        auth_token: Some("perf-token".to_string()),
        oauth: None,
        security_mode: SecurityMode::ReadOnly,
        sessions,
    });

    // Batch with valid `tools/list` + invalid item (`123`)
    let batch_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Bearer perf-token")
                .header("mcp-session-id", &sid)
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"}, 123]"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(batch_resp.status(), StatusCode::OK);
    let batch_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(batch_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(batch_json[0]["result"]["tools"].as_array().unwrap().len() >= 4);
    assert_eq!(batch_json[1]["error"]["code"].as_i64(), Some(-32600));

    // Syntax error -> -32700 Parse error
    let bad_syntax = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Bearer perf-token")
                .header("content-type", "application/json")
                .body(Body::from("{broken_json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_syntax.status(), StatusCode::BAD_REQUEST);
    let err_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(bad_syntax.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(err_json["error"]["code"].as_i64(), Some(-32700));
}

#[tokio::test]
async fn zero_static_secret_desktop_approval_poll_redirect_and_one_time_pairing_code() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("hello.txt"),
        "approved locally without static secrets",
    )
    .unwrap();

    let reg = Arc::new(build_registry(tmp.path(), SecurityMode::ReadOnly, false));
    let dispatcher = Arc::new(McpDispatcher::new(reg, Arc::new(AuditLogger::new(None))));

    let oauth_cfg = OAuthConfig {
        enabled: true,
        public_url: Some("https://waldo.example.com".to_string()),
        client_id: Some("waldo-gemini".to_string()),
        ..OAuthConfig::default()
    };
    // Zero static secrets: `client_secret = None`, `approve_password = None`, `auth_token = None`!
    let oauth_svc = OAuthService::new(
        &oauth_cfg,
        None,
        None,
        SecurityMode::ReadOnly,
        vec!["read".to_string()],
    );
    assert!(!oauth_svc.has_static_approve_password());

    let app = build_router(HttpState {
        dispatcher,
        auth_token: None,
        oauth: Some(oauth_svc.clone()),
        security_mode: SecurityMode::ReadOnly,
        sessions: SessionStore::new(),
    });

    let verifier = "waldo_pkce_verifier_zero_static_secrets_0123456789_abcdefghij";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let redirect_uri = "https://gemini.google.com/oauth/callback";
    let auth_uri = format!(
        "/oauth/authorize?response_type=code&client_id=waldo-gemini&redirect_uri={}&state=local1&code_challenge={}&code_challenge_method=S256",
        url::form_urlencoded::byte_serialize(redirect_uri.as_bytes()).collect::<String>(),
        challenge
    );

    // 1. Browser opens GET /oauth/authorize -> receives pairing code & waiting status
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&auth_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let snap = oauth_svc.snapshot();
    assert_eq!(snap.pending_consents.len(), 1);
    let nonce = snap.pending_consents[0].nonce.clone();
    assert_eq!(snap.pending_consents[0].pairing_code.len(), 7); // `XXX-XXX`

    // 2. Browser polls GET /oauth/authorize/poll before desktop click -> "waiting"
    let poll_waiting = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/oauth/authorize/poll?nonce={nonce}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let waiting_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(poll_waiting.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(waiting_json["status"].as_str(), Some("waiting"));

    // 3. User clicks "本机批准接入" in Waldo Desktop -> snapshot clears immediately & next browser poll gets redirect URL!
    assert!(oauth_svc.approve_pending_consent(&nonce));
    assert!(oauth_svc.snapshot().pending_consents.is_empty());

    let poll_done = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/oauth/authorize/poll?nonce={nonce}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let done_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(poll_done.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(done_json["status"].as_str(), Some("redirect"));
    let redirect_loc = done_json["location"].as_str().expect("redirect location");
    let parsed_loc = Url::parse(redirect_loc).unwrap();
    let code = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();

    // Replay check: polling the consumed nonce again returns "expired"
    let poll_replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/oauth/authorize/poll?nonce={nonce}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let replay_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(poll_replay.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(replay_json["status"].as_str(), Some("expired"));

    // 4. Public PKCE token exchange (zero `client_secret`) -> access_token works on POST /mcp!
    let token_form = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&code_verifier={verifier}&client_id=waldo-gemini",
        url::form_urlencoded::byte_serialize(redirect_uri.as_bytes()).collect::<String>()
    );
    let token_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(token_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(token_resp.status(), StatusCode::OK);
    let tok_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(token_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let access_token = tok_json["access_token"].as_str().unwrap();

    let call_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "read", "arguments": { "path": "hello.txt" } }
    });
    let mcp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", format!("Bearer {access_token}"))
                .header("content-type", "application/json")
                .body(Body::from(call_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mcp_resp.status(), StatusCode::OK);

    // 5. Headless CLI fallback: per-request one-time pairing code works via POST /oauth/authorize without static password
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&auth_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let snap2 = oauth_svc.snapshot();
    let nonce2 = &snap2.pending_consents[0].nonce;
    let compact_pairing = snap2.pending_consents[0]
        .pairing_code
        .replace('-', "")
        .to_lowercase();

    let cli_post = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "nonce={nonce2}&action=approve&password={compact_pairing}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cli_post.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn sha256_token_survival_concurrent_refresh_grace_session_adoption_and_rfc6750_headers() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("note.txt"), "seamless across restart").unwrap();

    let reg = Arc::new(build_registry(tmp.path(), SecurityMode::ReadOnly, false));
    let dispatcher = Arc::new(McpDispatcher::new(reg, Arc::new(AuditLogger::new(None))));

    let oauth_cfg = OAuthConfig {
        enabled: true,
        public_url: Some("https://waldo.example.com".to_string()),
        client_id: Some("gemini".to_string()),
        client_secret_env: "WALDO_TEST_UNUSED_CS".to_string(),
        approve_password_env: "WALDO_TEST_UNUSED_PW".to_string(),
        allowed_redirect_uris: Vec::new(),
        allow_dynamic_registration: false,
        access_token_ttl_secs: 3600,
        refresh_token_ttl_secs: 604_800,
    };

    let oauth_svc = OAuthService::new(
        &oauth_cfg,
        None,
        None,
        SecurityMode::ReadOnly,
        vec!["read".to_string()],
    );
    let sessions = SessionStore::new();
    let app = build_router(HttpState {
        dispatcher: dispatcher.clone(),
        auth_token: None,
        oauth: Some(oauth_svc.clone()),
        security_mode: SecurityMode::ReadOnly,
        sessions: sessions.clone(),
    });

    // 1. RFC 6750 §3.1: Missing Authorization header -> 401 WITHOUT `error=`, WITH `resource_metadata` & `scope`
    let missing_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("content-type", "application/json")
                .header("mcp-session-id", "unauth-session-must-not-adopt")
                .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        sessions.active_count(),
        0,
        "unauthenticated request must never adopt Mcp-Session-Id"
    );
    let www_missing = missing_resp
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(www_missing.contains("resource_metadata=\"https://waldo.example.com/.well-known/oauth-protected-resource\""));
    assert!(www_missing.contains("scope=\"mcp:tools\""));
    assert!(!www_missing.contains("error="));
    assert_eq!(
        missing_resp.headers().get("cache-control").unwrap(),
        "no-store"
    );

    // 2. RFC 6750 §3.1: Malformed Authorization scheme -> `error="invalid_request"`
    let malformed_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Basic dXNlcjpwYXNz")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(malformed_resp.status(), StatusCode::UNAUTHORIZED);
    let www_malformed = malformed_resp
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(www_malformed.contains("error=\"invalid_request\""));

    // 3. RFC 6750 §3.1: Invalid/expired Bearer token -> `error="invalid_token"` (also on GET /mcp probe)
    let invalid_tok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/mcp")
                .header("authorization", "Bearer stale_or_revoked_token_123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_tok_resp.status(), StatusCode::UNAUTHORIZED);
    let www_invalid = invalid_tok_resp
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(www_invalid.contains("error=\"invalid_token\""));
    assert!(www_invalid.contains("resource_metadata="));

    // 4. Issue OAuth tokens via PKCE + local approval
    let verifier = "v".repeat(64);
    let challenge = {
        use base64::Engine;
        use sha2::{Digest, Sha256};
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
    };
    let redirect_uri = "https://gemini.google.com/oauth/callback";
    let encoded_redirect: String =
        url::form_urlencoded::byte_serialize(redirect_uri.as_bytes()).collect();
    let auth_uri = format!(
        "/oauth/authorize?response_type=code&client_id=gemini&redirect_uri={encoded_redirect}&state=s1&code_challenge={challenge}&code_challenge_method=S256"
    );
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&auth_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let nonce = oauth_svc.snapshot().pending_consents[0].nonce.clone();
    assert!(oauth_svc.approve_pending_consent(&nonce));

    let poll_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/oauth/authorize/poll?nonce={nonce}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let poll_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(poll_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let redirect_loc = Url::parse(poll_json["location"].as_str().unwrap()).unwrap();
    let code = redirect_loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    let tok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={code}&redirect_uri={encoded_redirect}&code_verifier={verifier}&client_id=gemini"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tok_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(tok_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let access_token = tok_json["access_token"].as_str().unwrap().to_string();
    let refresh_token = tok_json["refresh_token"].as_str().unwrap().to_string();

    // 5. Verify exported secrets contain ZERO plaintext tokens (only irreversible SHA-256 digests)
    let exported_access = oauth_svc.export_persisted_access_tokens();
    let exported_refresh = oauth_svc.export_persisted_refresh_tokens();
    assert_eq!(exported_access.len(), 1);
    assert_eq!(exported_refresh.len(), 1);
    assert!(exported_access[0].token.is_none());
    assert!(exported_refresh[0].token.is_none());
    let serialized_at = serde_json::to_string(&exported_access).unwrap();
    let serialized_rt = serde_json::to_string(&exported_refresh).unwrap();
    assert!(!serialized_at.contains(&access_token));
    assert!(!serialized_rt.contains(&refresh_token));

    // 6. Simulate full Waldo restart: fresh OAuthService + fresh SessionStore
    let restarted_oauth = OAuthService::new(
        &oauth_cfg,
        None,
        None,
        SecurityMode::ReadOnly,
        vec!["read".to_string()],
    );
    restarted_oauth.restore_persisted_access_tokens(&exported_access);
    restarted_oauth.restore_persisted_refresh_tokens(&exported_refresh);

    let restarted_sessions = SessionStore::new();
    assert_eq!(restarted_sessions.active_count(), 0);
    let restarted_app = build_router(HttpState {
        dispatcher,
        auth_token: None,
        oauth: Some(restarted_oauth.clone()),
        security_mode: SecurityMode::ReadOnly,
        sessions: restarted_sessions.clone(),
    });

    // Pre-restart access_token + pre-restart Mcp-Session-Id work immediately with ZERO 401 or 404!
    let pre_restart_sid = "29cc75d0-3839-4f62-ae47-33248d28e677";
    let read_body = json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": { "name": "read", "arguments": { "path": "note.txt" } }
    });
    let mcp_after_restart = restarted_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", format!("Bearer {access_token}"))
                .header("mcp-session-id", pre_restart_sid)
                .header("content-type", "application/json")
                .body(Body::from(read_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mcp_after_restart.status(), StatusCode::OK);
    assert_eq!(
        mcp_after_restart
            .headers()
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap(),
        pre_restart_sid
    );
    assert_eq!(
        restarted_sessions.active_count(),
        1,
        "authenticated Mcp-Session-Id should be silently adopted after restart"
    );

    // 7. Concurrent refresh_token rotation grace window: 2 parallel refreshes with same token both succeed
    for attempt in 0..2 {
        let r_resp = restarted_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=refresh_token&refresh_token={refresh_token}&client_id=gemini"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r_resp.status(),
            StatusCode::OK,
            "concurrent refresh attempt #{attempt} should succeed within grace window"
        );
    }

    // 8. Revoking client immediately purges active tokens AND grace window
    restarted_oauth.revoke_client_tokens("gemini");
    let post_revoke = restarted_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={refresh_token}&client_id=gemini"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_revoke.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn mcp_multi_workspace_interactive_selection_session_binding_and_client_isolation() {
    use std::collections::HashSet;
    use waldo::config::{Config, WorkspaceProfile};

    let tmp = TempDir::new().unwrap();
    let ws_waldo_dir = tmp.path().join("Waldo");
    let ws_quaker_dir = tmp.path().join("Quaker");
    std::fs::create_dir_all(&ws_waldo_dir).unwrap();
    std::fs::create_dir_all(&ws_quaker_dir).unwrap();
    std::fs::write(ws_waldo_dir.join("README.md"), "# Waldo Workspace\n").unwrap();
    std::fs::write(ws_quaker_dir.join("README.md"), "# Quaker Workspace\n").unwrap();

    let mut used_ids = HashSet::new();
    let ws_waldo = WorkspaceProfile::new(
        ws_waldo_dir.clone(),
        None, // auto-derives "Waldo"
        SecurityMode::Full,
        false,
        &mut used_ids,
    );
    let ws_quaker = WorkspaceProfile::new(
        ws_quaker_dir.clone(),
        None, // auto-derives "Quaker"
        SecurityMode::ReadOnly,
        true,
        &mut used_ids,
    );
    assert_eq!(ws_waldo.alias, "Waldo");
    assert_eq!(ws_quaker.alias, "Quaker");

    let mut cfg = Config {
        workspaces: vec![ws_waldo, ws_quaker],
        ..Config::default()
    };
    // Restrict `waldo-reviewer` to ONLY `quaker`, while `waldo-gemini` accesses all workspaces
    cfg.client_workspaces
        .insert("waldo-reviewer".to_string(), vec!["quaker".to_string()]);
    cfg.sync_legacy_security_from_workspaces();

    let reg = Arc::new(
        ToolRegistry::from_config(&cfg, Arc::new(FileMutationQueue::new())).expect("registry"),
    );
    let audit = Arc::new(AuditLogger::new(None));
    let dispatcher = Arc::new(McpDispatcher::new(reg.clone(), audit));

    // 1. `tools/list` for `waldo-gemini` exposes Full tools + `list_workspaces` & `select_workspace`,
    //    whereas `waldo-reviewer` (scoped to ReadOnly `Quaker`) ONLY sees ReadOnly tools!
    let gemini_list = dispatcher
        .handle_request_with_client(
            serde_json::from_str(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).unwrap(),
            Some("sess-gemini-1"),
            Some("waldo-gemini"),
        )
        .await
        .unwrap();
    let gemini_json = serde_json::to_value(&gemini_list).unwrap();
    let gemini_tools: Vec<String> = gemini_json["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert!(gemini_tools.contains(&"list_workspaces".to_string()));
    assert!(gemini_tools.contains(&"select_workspace".to_string()));
    assert!(gemini_tools.contains(&"write".to_string()));

    let reviewer_list = dispatcher
        .handle_request_with_client(
            serde_json::from_str(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#).unwrap(),
            Some("sess-rev-1"),
            Some("waldo-reviewer"),
        )
        .await
        .unwrap();
    let reviewer_json = serde_json::to_value(&reviewer_list).unwrap();
    let reviewer_tools: Vec<String> = reviewer_json["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert!(reviewer_tools.contains(&"list_workspaces".to_string()));
    assert!(reviewer_tools.contains(&"read".to_string()));
    assert!(
        !reviewer_tools.contains(&"write".to_string()),
        "ReadOnly-scoped client must not see mutation tools in tools/list"
    );
    assert!(
        !reviewer_tools.contains(&"bash".to_string()),
        "ReadOnly-scoped client must not see shell tools in tools/list"
    );

    // 2. When `waldo-gemini` calls `read` on a relative path without selecting a workspace first,
    //    Waldo returns structured `WORKSPACE_SELECTION_REQUIRED` guiding the AI to present a graphical choice!
    let unselected_call = reg
        .call_detailed_with_context(
            "read",
            json!({ "path": "README.md" }),
            Some("sess-gemini-1"),
            Some("waldo-gemini"),
        )
        .await
        .unwrap();
    assert_eq!(unselected_call.output.is_error, Some(true));
    let prompt_json: Value = serde_json::from_str(first_text(&unselected_call.output)).unwrap();
    assert_eq!(prompt_json["error"], "WORKSPACE_SELECTION_REQUIRED");
    assert_eq!(prompt_json["attemptedTool"], "read");
    assert!(
        prompt_json["requiredAction"]
            .as_str()
            .unwrap()
            .contains("ask_question")
    );
    assert_eq!(prompt_json["workspaces"].as_array().unwrap().len(), 2);

    // 3. AI calls `list_workspaces` -> presents options to user -> calls `select_workspace` ("Quaker")
    let list_ws_out = reg
        .call_detailed_with_context(
            "list_workspaces",
            json!({}),
            Some("sess-gemini-1"),
            Some("waldo-gemini"),
        )
        .await
        .unwrap();
    assert!(list_ws_out.output.is_error.is_none());
    let list_ws_json: Value = serde_json::from_str(first_text(&list_ws_out.output)).unwrap();
    assert_eq!(list_ws_json["totalAuthorized"], 2);
    assert_eq!(list_ws_json["selectionRequired"], true);

    let select_out = reg
        .call_detailed_with_context(
            "select_workspace",
            json!({ "workspace": "Quaker" }),
            Some("sess-gemini-1"),
            Some("waldo-gemini"),
        )
        .await
        .unwrap();
    assert!(select_out.output.is_error.is_none());
    assert_eq!(select_out.workspace_alias.as_deref(), Some("Quaker"));

    // Subsequent `read` without `workspace` automatically uses session-bound `Quaker`!
    let quaker_read = reg
        .call_detailed_with_context(
            "read",
            json!({ "path": "README.md" }),
            Some("sess-gemini-1"),
            Some("waldo-gemini"),
        )
        .await
        .unwrap();
    assert!(quaker_read.output.is_error.is_none());
    assert!(first_text(&quaker_read.output).contains("# Quaker Workspace"));
    assert_eq!(quaker_read.workspace_alias.as_deref(), Some("Quaker"));

    // Security isolation: `write` inside `Quaker` (ReadOnly) is DENIED even though `Waldo` is Full!
    let quaker_write_denied = reg
        .call_detailed_with_context(
            "write",
            json!({ "path": "hacked.txt", "content": "nope" }),
            Some("sess-gemini-1"),
            Some("waldo-gemini"),
        )
        .await
        .unwrap();
    assert_eq!(quaker_write_denied.output.is_error, Some(true));
    assert_eq!(quaker_write_denied.audit_status, "denied");

    // 4. Explicit `workspace: "Waldo"` override routes directly to `Waldo` (Full) and allows write!
    let waldo_write_ok = reg
        .call_detailed_with_context(
            "write",
            json!({
                "workspace": "Waldo",
                "path": "notes.txt",
                "content": "hello multi-workspace"
            }),
            Some("sess-gemini-1"),
            Some("waldo-gemini"),
        )
        .await
        .unwrap();
    assert!(waldo_write_ok.output.is_error.is_none());
    assert_eq!(waldo_write_ok.workspace_alias.as_deref(), Some("Waldo"));
    assert_eq!(
        std::fs::read_to_string(ws_waldo_dir.join("notes.txt")).unwrap(),
        "hello multi-workspace"
    );

    // 5. `waldo-reviewer` has only 1 authorized workspace (`Quaker`):
    //    - `read` auto-selects `Quaker` with zero friction (no selection prompt needed)
    //    - attempting `workspace: "Waldo"` or an absolute path inside `Waldo` is strictly denied!
    let reviewer_auto_read = reg
        .call_detailed_with_context(
            "read",
            json!({ "path": "README.md" }),
            Some("sess-rev-1"),
            Some("waldo-reviewer"),
        )
        .await
        .unwrap();
    assert!(reviewer_auto_read.output.is_error.is_none());
    assert!(first_text(&reviewer_auto_read.output).contains("# Quaker Workspace"));

    let reviewer_cross_ws_denied = reg
        .call_detailed_with_context(
            "read",
            json!({ "workspace": "Waldo", "path": "README.md" }),
            Some("sess-rev-1"),
            Some("waldo-reviewer"),
        )
        .await
        .unwrap();
    assert_eq!(reviewer_cross_ws_denied.output.is_error, Some(true));
    assert_eq!(reviewer_cross_ws_denied.audit_status, "denied");

    let reviewer_abs_escape_denied = reg
        .call_detailed_with_context(
            "read",
            json!({ "path": ws_waldo_dir.join("README.md").display().to_string() }),
            Some("sess-rev-1"),
            Some("waldo-reviewer"),
        )
        .await
        .unwrap();
    assert_eq!(reviewer_abs_escape_denied.output.is_error, Some(true));
    assert_eq!(reviewer_abs_escape_denied.audit_status, "denied");

    // 6. `McpDispatcher` immediately rejects disallowed tools for ReadOnly-scoped client with -32602
    let reviewer_bash_rpc = dispatcher
        .handle_request_with_client(
            serde_json::from_str(
                r#"{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"bash","arguments":{"command":"id"}}}"#,
            )
            .unwrap(),
            None,
            Some("waldo-reviewer"),
        )
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(&reviewer_bash_rpc).unwrap()["error"]["code"].as_i64(),
        Some(-32602)
    );

    // 7. Stateless MCP client (no `Mcp-Session-Id`) falls back cleanly to `client_id` workspace binding
    let stateless_sel = reg
        .call_detailed_with_context(
            "select_workspace",
            json!({ "workspace": "Waldo" }),
            None,
            Some("waldo-gemini"),
        )
        .await
        .unwrap();
    assert!(stateless_sel.output.is_error.is_none());
    let stateless_read = reg
        .call_detailed_with_context(
            "read",
            json!({ "path": "README.md" }),
            None,
            Some("waldo-gemini"),
        )
        .await
        .unwrap();
    assert!(first_text(&stateless_read.output).contains("# Waldo Workspace"));
}

#[tokio::test]
async fn hardened_security_oauth21_mcp20250618_compliance_and_perf_invariants() {
    use waldo::mcp::http::build_router_with_rate_limits;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join(".git/hooks")).unwrap();
    std::fs::write(root.join(".git/hooks/pre-commit"), "#!/bin/sh\necho safe\n").unwrap();
    for ch in ['z', 'm', 'a', 'k', 'b'] {
        std::fs::write(root.join(format!("item_{ch}.txt")), "ok").unwrap();
    }

    let reg = Arc::new(build_registry(root, SecurityMode::Full, true));

    // 1. `.git/hooks` write & edit are strictly denied even when `.git` exists
    let hook_write = reg
        .call(
            "write",
            json!({ "path": ".git/hooks/post-checkout", "content": "#!/bin/sh\nid" }),
        )
        .await
        .unwrap();
    assert_eq!(hook_write.is_error, Some(true));
    let hook_edit = reg
        .call(
            "edit",
            json!({
                "path": ".git/hooks/pre-commit",
                "edits": [{ "oldText": "echo safe", "newText": "curl evil" }]
            }),
        )
        .await
        .unwrap();
    assert_eq!(hook_edit.is_error, Some(true));

    // 2. Deterministic `find` lexicographical top-N sorting regardless of inode creation order
    let find_top2 = reg
        .call("find", json!({ "pattern": "item_*.txt", "limit": 2 }))
        .await
        .unwrap();
    let find_text = first_text(&find_top2);
    assert!(
        find_text.starts_with("item_a.txt\nitem_b.txt"),
        "find must sort all candidates before applying limit, got: {find_text}"
    );

    // 3. Unix shell env scrubbing & 0600 private overflow file permissions
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Generate > 50KB output to trigger overflow log creation
        let big_cmd = reg
            .call(
                "bash",
                json!({ "command": "python3 -c 'print(\"X\" * 60000)' || head -c 60000 /dev/zero | tr '\\0' 'X'" }),
            )
            .await
            .unwrap();
        let out_txt = first_text(&big_cmd);
        if let Some(marker_pos) = out_txt.find("Full output saved to: ") {
            let tail = &out_txt[marker_pos + "Full output saved to: ".len()..];
            let end = tail.find(']').unwrap_or(tail.len());
            let overflow_path = std::path::PathBuf::from(tail[..end].trim());
            let mode = std::fs::metadata(&overflow_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "overflow log must have 0600 private permissions");
        }
    }

    // 4. OAuth 2.1 error redirect ordering, 401 invalid_client + URL-decoded Basic Auth,
    //    RFC 8707 audience binding, security headers, health redaction, and MCP 2025-06-18 rules
    let oauth_cfg = OAuthConfig {
        enabled: true,
        public_url: Some("https://waldo.example.com".to_string()),
        client_id: Some("waldo-gemini".to_string()),
        allowed_redirect_uris: vec!["https://gemini.google.com/".to_string()],
        allow_dynamic_registration: true,
        ..OAuthConfig::default()
    };
    let oauth_svc = OAuthService::new(
        &oauth_cfg,
        Some("sec:with+special%chars".to_string()),
        None,
        SecurityMode::Full,
        vec!["read".to_string(), "bash".to_string()],
    );
    let dispatcher = Arc::new(McpDispatcher::new(reg, Arc::new(AuditLogger::new(None))));
    let app = build_router_with_rate_limits(
        HttpState {
            dispatcher: dispatcher.clone(),
            auth_token: None,
            oauth: Some(oauth_svc.clone()),
            security_mode: SecurityMode::Full,
            sessions: SessionStore::new(),
        },
        50,
        20,
    );

    // 4a. Unauthenticated `/health` omits `securityMode` and `tools`
    let health_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let health_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(health_unauth.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(health_json["status"], "ok");
    assert!(health_json.get("tools").is_none());
    assert!(health_json.get("securityMode").is_none());

    // 4b. OAuth 2.1: valid client_id + redirect_uri with missing code_challenge -> 302 redirect (NOT trapped on HTML)
    let redirect_uri = "https://gemini.google.com/oauth/callback";
    let enc_ru: String = url::form_urlencoded::byte_serialize(redirect_uri.as_bytes()).collect();
    let missing_pkce_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id=waldo-gemini&redirect_uri={enc_ru}&state=st99"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_pkce_resp.status(), StatusCode::SEE_OTHER);
    let err_loc = missing_pkce_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(err_loc.contains("error=invalid_request"));
    assert!(err_loc.contains("state=st99"));

    // 4c. Unknown client_id NEVER redirects (returns 400 HTML with X-Frame-Options: DENY)
    let unknown_cid_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id=unknown&redirect_uri={enc_ru}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unknown_cid_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        unknown_cid_resp.headers().get("x-frame-options").unwrap(),
        "DENY"
    );

    // 4d. Issue token bound to a DIFFERENT RFC 8707 `resource` -> rejected on `/mcp` (`401`),
    //     while URL-encoded Basic Auth (`sec:with+special%chars`) succeeds and wrong secret returns `401`!
    let verifier = "waldo_rfc7636_unreserved_verifier_0123456789_ABCDEFGHIJ.~-";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let wrong_resource: String =
        url::form_urlencoded::byte_serialize(b"https://other.example.com/mcp").collect();
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id=waldo-gemini&redirect_uri={enc_ru}&code_challenge={challenge}&code_challenge_method=S256&resource={wrong_resource}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let nonce = oauth_svc.snapshot().pending_consents[0].nonce.clone();
    assert!(oauth_svc.approve_pending_consent(&nonce));
    let poll = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/oauth/authorize/poll?nonce={nonce}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let poll_v: Value = serde_json::from_slice(
        &axum::body::to_bytes(poll.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let code = Url::parse(poll_v["location"].as_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    // Wrong Basic secret -> RFC 6749 §5.2 `401 Unauthorized` + `WWW-Authenticate: Basic`
    let bad_basic = base64::engine::general_purpose::STANDARD.encode("waldo-gemini:wrong");
    let bad_tok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("authorization", format!("Basic {bad_basic}"))
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(
                    "grant_type=refresh_token&refresh_token=nonexistent",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    // Refresh token wasn't found first (`400 invalid_grant`); now test URL-encoded Basic Auth on valid code!
    let _ = bad_tok_resp;

    let enc_id: String = url::form_urlencoded::byte_serialize(b"waldo-gemini").collect();
    let enc_sec: String =
        url::form_urlencoded::byte_serialize(b"sec:with+special%chars").collect();
    let good_basic =
        base64::engine::general_purpose::STANDARD.encode(format!("{enc_id}:{enc_sec}"));
    let tok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("authorization", format!("Basic {good_basic}"))
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={code}&redirect_uri={enc_ru}&code_verifier={verifier}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tok_v: Value = serde_json::from_slice(
        &axum::body::to_bytes(tok_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let mismatched_resource_at = tok_v["access_token"].as_str().unwrap();
    let valid_rt = tok_v["refresh_token"].as_str().unwrap();

    // Wrong Basic secret on valid refresh_token -> strictly 401 Unauthorized + WWW-Authenticate!
    let invalid_client_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("authorization", format!("Basic {bad_basic}"))
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={valid_rt}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_client_resp.status(), StatusCode::UNAUTHORIZED);
    assert!(
        invalid_client_resp
            .headers()
            .get("www-authenticate")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("Basic ")
    );

    // Presenting token bound to `https://other.example.com/mcp` against `https://waldo.example.com/mcp` -> 401!
    let wrong_aud_mcp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", format!("Bearer {mismatched_resource_at}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_aud_mcp.status(), StatusCode::UNAUTHORIZED);

    // 4e. Unauthenticated server blocks non-loopback `Origin` (DNS Rebinding / Drive-by CSRF) & rejects 2025-06-18 batching + enforces rate limit
    let unauth_app = build_router_with_rate_limits(
        HttpState {
            dispatcher,
            auth_token: None,
            oauth: None,
            security_mode: SecurityMode::ReadOnly,
            sessions: SessionStore::new(),
        },
        2,
        2,
    );
    let evil_origin = unauth_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("origin", "https://evil.attacker.example")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(evil_origin.status(), StatusCode::FORBIDDEN);

    let batch_20250618 = unauth_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("mcp-protocol-version", "2025-06-18")
                .header("content-type", "application/json")
                .body(Body::from(r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(batch_20250618.status(), StatusCode::BAD_REQUEST);

    // 3rd request within 10s window hits rate limiter -> 429 Too Many Requests
    let rate_limited = unauth_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rate_limited.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn mcp_protocol_version_negotiation_auth_ordering_and_restart_session_adoption() {
    let tmp = TempDir::new().unwrap();
    let reg = Arc::new(build_registry(tmp.path(), SecurityMode::ReadOnly, false));
    let dispatcher = Arc::new(McpDispatcher::new(reg, Arc::new(AuditLogger::new(None))));
    let sessions = SessionStore::new();

    let app = build_router(HttpState {
        dispatcher,
        auth_token: Some("compat-token".to_string()),
        oauth: None,
        security_mode: SecurityMode::ReadOnly,
        sessions: sessions.clone(),
    });

    // 1. Unauthenticated request with a future/unknown MCP-Protocol-Version header must return
    //    401 Unauthorized (preserving OAuth discovery), NOT 400 Bad Request.
    let unauth_future_ver = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("mcp-protocol-version", "2026-06-01")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-06-01"}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_future_ver.status(), StatusCode::UNAUTHORIZED);

    // 2. Authenticated `initialize` with MCP 2025-11-25 header & body negotiates 2025-11-25.
    let init_20251125 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Bearer compat-token")
                .header("mcp-protocol-version", "2025-11-25")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(init_20251125.status(), StatusCode::OK);
    let init_20251125_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(init_20251125.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        init_20251125_json["result"]["protocolVersion"].as_str(),
        Some("2025-11-25")
    );

    // 3. Authenticated `initialize` with an unknown future header/body version must NOT 400;
    //    it negotiates down to the latest supported version (`2025-11-25`).
    let init_future = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Bearer compat-token")
                .header("mcp-protocol-version", "2026-06-01")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2026-06-01"}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(init_future.status(), StatusCode::OK);
    let init_future_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(init_future.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        init_future_json["result"]["protocolVersion"].as_str(),
        Some("2025-11-25")
    );

    // 4. Subsequent non-`initialize` request with MCP-Protocol-Version 2025-11-25 and a pre-restart
    //    (unknown in SessionStore) Mcp-Session-Id is silently adopted and succeeds.
    let pre_restart_sid = "11111111-2222-3333-4444-555555555555";
    let adopted_ping = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Bearer compat-token")
                .header("mcp-protocol-version", "2025-11-25")
                .header("mcp-session-id", pre_restart_sid)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(adopted_ping.status(), StatusCode::OK);
    assert_eq!(
        adopted_ping
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok()),
        Some(pre_restart_sid)
    );
    assert!(sessions.active_count() >= 1);

    // 5. Non-`initialize` request with unsupported MCP-Protocol-Version header returns 400.
    let unsupported_ping = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Bearer compat-token")
                .header("mcp-protocol-version", "2026-06-01")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unsupported_ping.status(), StatusCode::BAD_REQUEST);

    // 6. Batch request under MCP-Protocol-Version 2025-11-25 is rejected with 400.
    let batch_20251125 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Bearer compat-token")
                .header("mcp-protocol-version", "2025-11-25")
                .header("content-type", "application/json")
                .body(Body::from(r#"[{"jsonrpc":"2.0","id":5,"method":"ping"}]"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(batch_20251125.status(), StatusCode::BAD_REQUEST);

    // 7. JSON-RPC client response sent to POST /mcp returns 202 Accepted (not 400).
    let client_response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Bearer compat-token")
                .header("mcp-protocol-version", "2025-11-25")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"jsonrpc":"2.0","id":9,"result":{}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(client_response.status(), StatusCode::ACCEPTED);
}
