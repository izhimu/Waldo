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
    let approval_html = String::from_utf8(
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(approval_html.contains("已在本机拒绝此次接入，正在返回客户端…"));
    assert!(approval_html.contains("data.decision === \"denied\""));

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
    assert_eq!(done_json["decision"].as_str(), Some("approved"));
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

    // 5. Security invariant: browser-visible `pairing_code` is strictly a visual SAS code and MUST NOT
    //    self-approve unauthenticated `POST /oauth/authorize` (preventing remote HTML scrape self-approval!),
    //    while authenticated Waldo CLI/GUI `approve_pending_consent(&compact_pairing)` succeeds cleanly.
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
    let nonce2 = snap2.pending_consents[0].nonce.clone();
    let compact_pairing = snap2.pending_consents[0]
        .pairing_code
        .replace('-', "")
        .to_lowercase();

    let unauth_web_self_approve = app
        .clone()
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
    assert_eq!(unauth_web_self_approve.status(), StatusCode::UNAUTHORIZED);

    // Authenticated Waldo CLI (`waldo oauth approve <CODE>`) / Management Node approves by pairing_code
    assert!(oauth_svc.approve_pending_consent(&compact_pairing));
    assert!(oauth_svc.snapshot().pending_consents.is_empty());

    // 6. Desktop rejection (`reject_pending_consent`) returns `decision: "denied"` + `error=access_denied` (never `approved` or `code=`).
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
    let nonce_denied = oauth_svc.snapshot().pending_consents[0].nonce.clone();
    assert!(oauth_svc.reject_pending_consent(&nonce_denied));
    assert!(oauth_svc.snapshot().pending_consents.is_empty());

    let poll_denied = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/oauth/authorize/poll?nonce={nonce_denied}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let denied_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(poll_denied.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(denied_json["status"].as_str(), Some("redirect"));
    assert_eq!(denied_json["decision"].as_str(), Some("denied"));
    let denied_loc = Url::parse(denied_json["location"].as_str().unwrap()).unwrap();
    assert!(denied_loc.query_pairs().all(|(k, _)| k != "code"));
    assert_eq!(
        denied_loc
            .query_pairs()
            .find(|(k, _)| k == "error")
            .map(|(_, v)| v.into_owned())
            .as_deref(),
        Some("access_denied")
    );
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
    assert!(www_missing.contains(
        "resource_metadata=\"https://waldo.example.com/.well-known/oauth-protected-resource\""
    ));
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
            assert_eq!(
                mode, 0o600,
                "overflow log must have 0600 private permissions"
            );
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
    let enc_sec: String = url::form_urlencoded::byte_serialize(b"sec:with+special%chars").collect();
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

#[tokio::test]
async fn distributed_worker_node_e2ee_sas_airlock_multi_node_mcp_routing_and_security() {
    use std::time::Duration;
    use waldo::cluster::{
        ClusterManager, UpstreamPhase, crypto::NodeIdentity, protocol::EnrollmentTicketPayload,
    };
    use waldo::config::{Config, WorkspaceProfile};

    // 1. Set up Gateway Waldo (`local` has workspace alias "Waldo") and Worker Waldo (`macbook-pro` ALSO has alias "Waldo")
    let gw_tmp = TempDir::new().unwrap();
    let wk_tmp = TempDir::new().unwrap();
    let gw_ws_dir = gw_tmp.path().join("Waldo");
    let wk_ws_dir = wk_tmp.path().join("Waldo");
    std::fs::create_dir_all(gw_ws_dir.join(".git")).unwrap();
    std::fs::create_dir_all(wk_ws_dir.join(".git")).unwrap();
    std::fs::write(gw_ws_dir.join("origin.txt"), "from-local-gateway\n").unwrap();
    std::fs::write(wk_ws_dir.join("origin.txt"), "from-remote-worker\n").unwrap();

    let mut gw_cfg = Config::default();
    gw_cfg.cluster.enabled = true;
    gw_cfg.cluster.lan_discovery = false;
    gw_cfg.cluster.node_id = "linux-gw".to_string();
    gw_cfg.cluster.node_alias = "Linux-Gateway".to_string();
    gw_cfg.workspaces = vec![WorkspaceProfile {
        id: "waldo".to_string(),
        alias: "Waldo".to_string(),
        path: gw_ws_dir.clone(),
        mode: SecurityMode::WorkspaceWrite,
        require_git_repo_for_write: true,
    }];
    gw_cfg.audit.log_file = Some(gw_tmp.path().join("gw-audit.jsonl"));

    let gw_reg =
        Arc::new(ToolRegistry::from_config(&gw_cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let gw_audit = Arc::new(AuditLogger::from_config(&gw_cfg.audit));
    let (gw_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let gw_cluster = ClusterManager::new(
        &gw_cfg,
        Arc::new(gw_id),
        &[],
        gw_reg.clone(),
        gw_audit.clone(),
    );
    gw_reg.attach_cluster(Arc::downgrade(&gw_cluster));
    let gw_disp = Arc::new(McpDispatcher::new(gw_reg.clone(), gw_audit.clone()));

    let app = build_router(HttpState {
        dispatcher: gw_disp.clone(),
        auth_token: Some("cluster-mcp-token".to_string()),
        oauth: None,
        security_mode: SecurityMode::Full,
        sessions: SessionStore::new(),
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let (gw_stop_tx, gw_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server_app = app.clone();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            server_app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = gw_stop_rx.await;
        })
        .await;
    });

    // 2. Configure Worker Waldo (`Full` mode locally, so we can test Gateway narrowing it to `WorkspaceWrite`)
    let mut wk_cfg = Config::default();
    wk_cfg.cluster.enabled = true;
    wk_cfg.cluster.lan_discovery = false;
    wk_cfg.cluster.node_id = "macbook-pro".to_string();
    wk_cfg.cluster.node_alias = "MacBook-Pro".to_string();
    wk_cfg.workspaces = vec![WorkspaceProfile {
        id: "waldo".to_string(),
        alias: "Waldo".to_string(),
        path: wk_ws_dir.clone(),
        mode: SecurityMode::Full,
        require_git_repo_for_write: true,
    }];
    wk_cfg.audit.log_file = Some(wk_tmp.path().join("wk-audit.jsonl"));

    let wk_reg =
        Arc::new(ToolRegistry::from_config(&wk_cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let wk_audit = Arc::new(AuditLogger::from_config(&wk_cfg.audit));
    let (wk_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let wk_cluster = ClusterManager::new(
        &wk_cfg,
        Arc::new(wk_id),
        &[],
        wk_reg.clone(),
        wk_audit.clone(),
    );
    wk_reg.attach_cluster(Arc::downgrade(&wk_cluster));

    // 3. Test MITM Public Key Pinning Defense: forged Gateway pubkey in ticket must be rejected by Worker!
    let ws_url = format!("ws://{gw_addr}/cluster/tunnel");
    let valid_invite = gw_cluster
        .mint_enrollment_ticket(120, Some(&ws_url), None)
        .unwrap();
    let decoded_ticket = EnrollmentTicketPayload::decode_uri(&valid_invite.join_uri).unwrap();
    let (rogue_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let mut mitm_ticket = decoded_ticket.clone();
    mitm_ticket.gw_pubkey_b64 = rogue_id.pubkey_b64().to_string();
    let mitm_uri = mitm_ticket.encode_uri().unwrap();

    let (mitm_wk_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let mitm_cluster = ClusterManager::new(
        &wk_cfg,
        Arc::new(mitm_wk_id),
        &[],
        wk_reg.clone(),
        wk_audit.clone(),
    );
    let mitm_up = mitm_cluster
        .add_upstream_from_ticket(&mitm_uri, Some("MITM-GW"), Vec::new())
        .unwrap();

    let mut mitm_blocked = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if let Some(st) = mitm_cluster
            .snapshot()
            .upstreams
            .iter()
            .find(|u| u.id == mitm_up.id)
            && let UpstreamPhase::Disconnected { ref error } = st.phase
            && error.contains("pinning mismatch")
        {
            mitm_blocked = true;
            break;
        }
    }
    mitm_cluster.stop_background_tasks();
    assert!(
        mitm_blocked,
        "Worker must abort when Gateway Ed25519 key mismatches pinned ticket"
    );

    // 4. Genuine Worker Enrollment via 6-digit SAS Airlock (fresh single-use ticket since MITM test consumed the token on Gateway hello)
    let fresh_invite = gw_cluster
        .mint_enrollment_ticket(120, Some(&ws_url), None)
        .unwrap();
    let up = wk_cluster
        .add_upstream_from_ticket(&fresh_invite.join_uri, Some("Linux-GW"), Vec::new())
        .unwrap();

    let mut gw_sas = None;
    let mut wk_sas = None;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(40)).await;
        let g_snap = gw_cluster.snapshot();
        let w_snap = wk_cluster.snapshot();
        if let Some(first) = g_snap.pending_airlocks.first() {
            gw_sas = Some((first.pairing_id.clone(), first.sas_code.clone()));
        }
        if let Some(u) = w_snap.upstreams.iter().find(|x| x.id == up.id)
            && let UpstreamPhase::WaitingSasApproval { ref sas_code } = u.phase
        {
            wk_sas = Some(sas_code.clone());
        }
        if gw_sas.is_some() && wk_sas.is_some() {
            break;
        }
    }
    let (pairing_id, gw_sas_code) = gw_sas.expect("Gateway received pending SAS Airlock");
    let wk_sas_code = wk_sas.expect("Worker entered WaitingSasApproval state");
    assert_eq!(
        gw_sas_code, wk_sas_code,
        "Both ends must derive identical 6-digit SAS"
    );

    // Replaying the already-consumed single-use ticket must fail!
    let (replay_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let replay_cluster = ClusterManager::new(
        &wk_cfg,
        Arc::new(replay_id),
        &[],
        wk_reg.clone(),
        wk_audit.clone(),
    );
    let rep_up = replay_cluster
        .add_upstream_from_ticket(&fresh_invite.join_uri, None, Vec::new())
        .unwrap();
    let mut replay_rejected = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(40)).await;
        if let Some(u) = replay_cluster
            .snapshot()
            .upstreams
            .iter()
            .find(|x| x.id == rep_up.id)
            && let UpstreamPhase::Disconnected { ref error } = u.phase
            && error.contains("already-used")
        {
            replay_rejected = true;
            break;
        }
    }
    replay_cluster.stop_background_tasks();
    assert!(
        replay_rejected,
        "Single-use enrollment ticket must reject replay"
    );

    // Approve Worker in Gateway SAS Airlock with `WorkspaceWrite` capability ceiling
    gw_cluster
        .approve_pending_airlock(&pairing_id, SecurityMode::WorkspaceWrite)
        .unwrap();

    for _ in 0..50 {
        if gw_cluster
            .snapshot()
            .workers
            .iter()
            .any(|w| w.node_id == "macbook-pro" && w.online)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        gw_cluster
            .snapshot()
            .workers
            .iter()
            .any(|w| w.node_id == "macbook-pro" && w.online)
    );

    // Helper for MCP HTTP calls against Gateway
    let mcp_call = |sid: Option<&str>, payload: Value| {
        let router = app.clone();
        let sid_owned = sid.map(String::from);
        async move {
            let mut builder = Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Bearer cluster-mcp-token")
                .header("content-type", "application/json");
            if let Some(s) = sid_owned {
                builder = builder.header("mcp-session-id", s);
            }
            let resp = router
                .oneshot(builder.body(Body::from(payload.to_string())).unwrap())
                .await
                .unwrap();
            let sid_hdr = resp
                .headers()
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok())
                .map(String::from);
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            let val: Value = serde_json::from_slice(&bytes).unwrap();
            (sid_hdr, val)
        }
    };

    let (sid_opt, _) = mcp_call(
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26" }
        }),
    )
    .await;
    let sid = sid_opt.expect("Mcp-Session-Id returned");

    // 5. `list_nodes` and `list_workspaces` expose both `local` and `macbook-pro`
    let (_, nodes_res) = mcp_call(
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "list_nodes", "arguments": {} }
        }),
    )
    .await;
    let nodes_json: Value =
        serde_json::from_str(nodes_res["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(nodes_json["totalNodes"], 2);
    assert_eq!(nodes_json["multiNodeActive"], true);

    let (_, ws_res) = mcp_call(
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "list_workspaces", "arguments": {} }
        }),
    )
    .await;
    let ws_json: Value =
        serde_json::from_str(ws_res["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(ws_json["totalAuthorized"], 2);
    assert_eq!(ws_json["selectionRequired"], true);

    // 6. Ambiguous Workspace Collision Protection: calling `read` with `workspace: "Waldo"` (without `node`) MUST be blocked!
    let (_, ambig_res) = mcp_call(
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "read",
                "arguments": { "workspace": "Waldo", "path": "origin.txt" }
            }
        }),
    )
    .await;
    assert_eq!(ambig_res["result"]["isError"], true);
    assert!(
        ambig_res["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("AMBIGUOUS_WORKSPACE_ACROSS_NODES")
    );

    // 7. `select_workspace` without `node` is blocked in multi-node mode, while `(node, workspace)` binds uniquely!
    let (_, missing_node_sel) = mcp_call(
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "select_workspace",
                "arguments": { "workspace": "Waldo" }
            }
        }),
    )
    .await;
    assert_eq!(missing_node_sel["result"]["isError"], true);

    let (_, ok_sel) = mcp_call(
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "select_workspace",
                "arguments": { "node": "macbook-pro", "workspace": "Waldo" }
            }
        }),
    )
    .await;
    assert!(ok_sel["result"]["isError"].is_null());

    // 8. Bound session transparently reads & edits on the remote Worker over the ChaCha20-Poly1305 tunnel!
    let (_, remote_read) = mcp_call(
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": "read", "arguments": { "path": "origin.txt" } }
        }),
    )
    .await;
    assert!(
        remote_read["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("from-remote-worker")
    );

    let (_, remote_edit) = mcp_call(
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "edit",
                "arguments": {
                    "path": "origin.txt",
                    "edits": [{ "oldText": "from-remote-worker", "newText": "edited-via-e2ee-tunnel" }]
                }
            }
        }),
    )
    .await;
    assert!(remote_edit["result"]["isError"].is_null());
    assert_eq!(
        std::fs::read_to_string(wk_ws_dir.join("origin.txt")).unwrap(),
        "edited-via-e2ee-tunnel\n"
    );
    assert_eq!(
        std::fs::read_to_string(gw_ws_dir.join("origin.txt")).unwrap(),
        "from-local-gateway\n"
    );

    // 9. Gateway Capability Ceiling blocks shell execution (`WorkspaceWrite` ceiling < Worker's `Full`), then allows when raised!
    let shell_tool = if cfg!(windows) { "powershell" } else { "bash" };
    let (_, ceiling_blocked) = mcp_call(
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": { "name": shell_tool, "arguments": { "command": "echo remote-shell-ok" } }
        }),
    )
    .await;
    assert_eq!(ceiling_blocked["error"]["code"], -32602);

    gw_cluster.set_worker_ceiling("macbook-pro", SecurityMode::Full);
    let (_, ceiling_allowed) = mcp_call(
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": shell_tool, "arguments": { "command": "echo remote-shell-ok" } }
        }),
    )
    .await;
    assert!(ceiling_allowed["result"]["isError"].is_null());
    assert!(
        ceiling_allowed["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("remote-shell-ok")
    );

    // 10. Offline Worker Fast Circuit-Breaker (`NODE_OFFLINE`) & Revocation
    wk_cluster.stop_background_tasks();
    for _ in 0..40 {
        if gw_cluster
            .snapshot()
            .workers
            .iter()
            .any(|w| w.node_id == "macbook-pro" && !w.online)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    let (_, offline_res) = mcp_call(
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "read", "arguments": { "path": "origin.txt" } }
        }),
    )
    .await;
    assert_eq!(offline_res["result"]["isError"], true);
    assert!(
        offline_res["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("NODE_OFFLINE")
    );

    assert!(gw_cluster.revoke_worker("macbook-pro"));
    gw_reg.clear_bindings_for_node("macbook-pro");
    assert!(gw_cluster.snapshot().workers.is_empty());

    let _ = gw_stop_tx.send(());
}

#[tokio::test]
async fn worker_node_lan_knock_ssrf_local_admin_auth_alias_expose_and_per_ip_rate_limit() {
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;
    use std::time::Duration;
    use waldo::cluster::{
        ClusterManager,
        crypto::NodeIdentity,
        protocol::{EnrollmentTicketPayload, LanKnockRequest, LocalAdminInviteRequest},
    };
    use waldo::config::{Config, WorkspaceProfile};

    let gw_tmp = TempDir::new().unwrap();
    let gw_ws = gw_tmp.path().join("gw-proj");
    std::fs::create_dir_all(gw_ws.join(".git")).unwrap();
    std::fs::write(gw_ws.join("readme.md"), "gateway").unwrap();

    let mut gw_cfg = Config::default();
    gw_cfg.cluster.enabled = true;
    gw_cfg.cluster.lan_discovery = true;
    gw_cfg.cluster.node_id = "gw-host".to_string();
    gw_cfg.cluster.node_alias = "Gateway-Host".to_string();
    gw_cfg.workspaces = vec![WorkspaceProfile {
        id: "gw-proj".to_string(),
        alias: "GW Project".to_string(),
        path: gw_ws,
        mode: SecurityMode::ReadOnly,
        require_git_repo_for_write: false,
    }];

    let gw_reg =
        Arc::new(ToolRegistry::from_config(&gw_cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let gw_audit = Arc::new(AuditLogger::new(None));
    let (gw_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let gw_admin_tok = gw_id.local_admin_token().to_string();
    let gw_cluster = ClusterManager::new(
        &gw_cfg,
        Arc::new(gw_id),
        &[],
        gw_reg.clone(),
        gw_audit.clone(),
    );
    gw_reg.attach_cluster(Arc::downgrade(&gw_cluster));
    let gw_disp = Arc::new(McpDispatcher::new(gw_reg.clone(), gw_audit));

    let app = build_router(HttpState {
        dispatcher: gw_disp,
        auth_token: Some("tok".to_string()),
        oauth: None,
        security_mode: SecurityMode::ReadOnly,
        sessions: SessionStore::new(),
    });

    // 1. `/cluster/lan-knock` security checks: proxy headers, public IP, and third-party SSRF reflection
    let (peer_gw_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let valid_peer_ticket = EnrollmentTicketPayload {
        gw_url: "ws://192.168.1.50:8787/cluster/tunnel".to_string(),
        gw_alias: "Office-Mac".to_string(),
        gw_pubkey_b64: peer_gw_id.pubkey_b64().to_string(),
        gw_pubkey_fp: peer_gw_id.fingerprint().to_string(),
        token: "secret-lan-token-1234567890".to_string(),
        exp_unix: chrono::Utc::now().timestamp() + 120,
        grant_management: false,
    };
    let knock_body = serde_json::to_vec(&LanKnockRequest {
        join_uri: valid_peer_ticket.encode_uri().unwrap(),
        gateway_alias: "Office-Mac".to_string(),
    })
    .unwrap();

    // 1a. Reverse-proxy header (`X-Forwarded-For`) must be blocked even if socket is 127.0.0.1!
    let mut proxied_req = Request::builder()
        .method("POST")
        .uri("/cluster/lan-knock")
        .header("content-type", "application/json")
        .header("x-forwarded-for", "203.0.113.9")
        .body(Body::from(knock_body.clone()))
        .unwrap();
    proxied_req.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:54321".parse::<SocketAddr>().unwrap(),
    ));
    let resp_proxied = app.clone().oneshot(proxied_req).await.unwrap();
    assert_eq!(resp_proxied.status(), StatusCode::FORBIDDEN);

    // 1b. Public IP socket must be blocked!
    let mut pub_req = Request::builder()
        .method("POST")
        .uri("/cluster/lan-knock")
        .header("content-type", "application/json")
        .body(Body::from(knock_body.clone()))
        .unwrap();
    pub_req.extensions_mut().insert(ConnectInfo(
        "203.0.113.9:54321".parse::<SocketAddr>().unwrap(),
    ));
    let resp_pub = app.clone().oneshot(pub_req).await.unwrap();
    assert_eq!(resp_pub.status(), StatusCode::FORBIDDEN);

    // 1c. SSRF reflection on LAN: peer `192.168.1.77` sending a ticket pointing to `192.168.1.50` must be rejected!
    let mut ssrf_req = Request::builder()
        .method("POST")
        .uri("/cluster/lan-knock")
        .header("content-type", "application/json")
        .body(Body::from(knock_body.clone()))
        .unwrap();
    ssrf_req.extensions_mut().insert(ConnectInfo(
        "192.168.1.77:54321".parse::<SocketAddr>().unwrap(),
    ));
    let resp_ssrf = app.clone().oneshot(ssrf_req).await.unwrap();
    assert_eq!(resp_ssrf.status(), StatusCode::BAD_REQUEST);
    assert!(gw_cluster.export_upstreams().is_empty());

    // 1d. Genuine direct LAN knock (`192.168.1.50`) queues into `pending_lan_knocks` WITHOUT auto-adding upstream!
    let mut ok_knock_req = Request::builder()
        .method("POST")
        .uri("/cluster/lan-knock")
        .header("content-type", "application/json")
        .body(Body::from(knock_body))
        .unwrap();
    ok_knock_req.extensions_mut().insert(ConnectInfo(
        "192.168.1.50:54321".parse::<SocketAddr>().unwrap(),
    ));
    let resp_ok_knock = app.clone().oneshot(ok_knock_req).await.unwrap();
    assert_eq!(resp_ok_knock.status(), StatusCode::ACCEPTED);
    assert!(
        gw_cluster.export_upstreams().is_empty(),
        "LAN knock must NEVER auto-persist or auto-connect without local user approval"
    );
    assert_eq!(gw_cluster.snapshot().pending_lan_knocks.len(), 1);
    let knock_id = gw_cluster.snapshot().pending_lan_knocks[0].knock_id.clone();
    assert!(gw_cluster.dismiss_lan_knock(&knock_id));
    assert!(gw_cluster.snapshot().pending_lan_knocks.is_empty());

    // 2. `/cluster/local-admin/*` loopback + anti-proxy + `0600`-derived Bearer auth defense-in-depth
    let invite_body = serde_json::to_vec(&LocalAdminInviteRequest {
        ttl_secs: 120,
        gateway_ws_url: None,
        grant_management: false,
        pre_approve: false,
        pre_approved_ceiling: None,
    })
    .unwrap();

    // Non-loopback LAN IP rejected even with valid admin token
    let mut lan_admin_req = Request::builder()
        .method("POST")
        .uri("/cluster/local-admin/invite")
        .header("authorization", format!("Bearer {gw_admin_tok}"))
        .header("content-type", "application/json")
        .body(Body::from(invite_body.clone()))
        .unwrap();
    lan_admin_req.extensions_mut().insert(ConnectInfo(
        "192.168.1.50:50000".parse::<SocketAddr>().unwrap(),
    ));
    assert_eq!(
        app.clone().oneshot(lan_admin_req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // Loopback with `Cf-Connecting-Ip` proxy header rejected
    let mut cf_admin_req = Request::builder()
        .method("POST")
        .uri("/cluster/local-admin/invite")
        .header("authorization", format!("Bearer {gw_admin_tok}"))
        .header("cf-connecting-ip", "198.51.100.2")
        .header("content-type", "application/json")
        .body(Body::from(invite_body.clone()))
        .unwrap();
    cf_admin_req.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:50000".parse::<SocketAddr>().unwrap(),
    ));
    assert_eq!(
        app.clone().oneshot(cf_admin_req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // Loopback with wrong token -> 401
    let mut bad_tok_req = Request::builder()
        .method("POST")
        .uri("/cluster/local-admin/invite")
        .header("authorization", "Bearer wrong-token")
        .header("content-type", "application/json")
        .body(Body::from(invite_body.clone()))
        .unwrap();
    bad_tok_req.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:50000".parse::<SocketAddr>().unwrap(),
    ));
    assert_eq!(
        app.clone().oneshot(bad_tok_req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // Loopback with genuine `0600`-derived token -> 200 OK
    let mut good_admin_req = Request::builder()
        .method("POST")
        .uri("/cluster/local-admin/invite")
        .header("authorization", format!("Bearer {gw_admin_tok}"))
        .header("content-type", "application/json")
        .body(Body::from(invite_body))
        .unwrap();
    good_admin_req.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:50000".parse::<SocketAddr>().unwrap(),
    ));
    assert_eq!(
        app.clone().oneshot(good_admin_req).await.unwrap().status(),
        StatusCode::OK
    );

    // 3. End-to-end TCP test for `--expose <Human Alias>` (where `alias != id`) & non-exposed isolation
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_app = app.clone();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            srv_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = stop_rx.await;
        })
        .await;
    });

    let wk_tmp = TempDir::new().unwrap();
    let pub_dir = wk_tmp.path().join("pub");
    let priv_dir = wk_tmp.path().join("priv");
    std::fs::create_dir_all(&pub_dir).unwrap();
    std::fs::create_dir_all(&priv_dir).unwrap();
    std::fs::write(pub_dir.join("visible.txt"), "shared-ok").unwrap();
    std::fs::write(priv_dir.join("secret.txt"), "never-exposed").unwrap();

    let mut wk_cfg = Config::default();
    wk_cfg.cluster.enabled = true;
    wk_cfg.cluster.lan_discovery = false;
    wk_cfg.cluster.node_id = "worker-two".to_string();
    wk_cfg.cluster.node_alias = "Worker Two".to_string();
    wk_cfg.workspaces = vec![
        WorkspaceProfile {
            id: "shared-repo".to_string(),
            alias: "My Shared Repo".to_string(), // Human alias with spaces != slug id!
            path: pub_dir,
            mode: SecurityMode::ReadOnly,
            require_git_repo_for_write: false,
        },
        WorkspaceProfile {
            id: "private-vault".to_string(),
            alias: "Private Vault".to_string(),
            path: priv_dir,
            mode: SecurityMode::Full,
            require_git_repo_for_write: false,
        },
    ];

    let wk_reg =
        Arc::new(ToolRegistry::from_config(&wk_cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let (wk_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let wk_cluster = ClusterManager::new(
        &wk_cfg,
        Arc::new(wk_id),
        &[],
        wk_reg.clone(),
        Arc::new(AuditLogger::new(None)),
    );

    let ws_url = format!("ws://{gw_addr}/cluster/tunnel");
    let ticket = gw_cluster
        .mint_enrollment_ticket(120, Some(&ws_url), Some(SecurityMode::Full))
        .unwrap();

    // Expose ONLY by human alias `"My Shared Repo"` (NOT `"shared-repo"` id!)
    let _ = wk_cluster
        .add_upstream_from_ticket(
            &ticket.join_uri,
            Some("GW"),
            vec!["My Shared Repo".to_string()],
        )
        .unwrap();

    for _ in 0..50 {
        if gw_cluster
            .snapshot()
            .workers
            .iter()
            .any(|w| w.node_id == "worker-two" && w.online)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    // Verify ONLY `shared-repo` is advertised to Gateway (`private-vault` stays hidden!)
    let wk_snap = gw_cluster
        .snapshot()
        .workers
        .into_iter()
        .find(|w| w.node_id == "worker-two")
        .unwrap();
    assert_eq!(wk_snap.workspaces.len(), 1);
    assert_eq!(wk_snap.workspaces[0].id, "shared-repo");

    // Verify reading via `node="worker-two", workspace="My Shared Repo"` succeeds end-to-end!
    let outcome = gw_reg
        .call_detailed_with_context(
            "read",
            json!({
                "node": "worker-two",
                "workspace": "My Shared Repo",
                "path": "visible.txt"
            }),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(outcome.audit_status, "ok");

    // Verify directly forging a tunnel RPC for `private-vault` is blocked by Worker sovereignty!
    let (forged_out, _) = gw_cluster
        .call_remote_tool(
            "worker-two",
            "read",
            json!({
                "workspace": "private-vault",
                "path": "secret.txt"
            }),
            None,
            None,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(forged_out.audit_status, "denied");

    // Verify directly forging a shell tunnel RPC on `shared-repo` (which is ReadOnly on Worker, even though Gateway ceiling is Full!) is blocked locally by Worker!
    let shell_tool = if cfg!(windows) { "powershell" } else { "bash" };
    let (forged_bash, _) = gw_cluster
        .call_remote_tool(
            "worker-two",
            shell_tool,
            json!({
                "workspace": "shared-repo",
                "command": "echo should-not-run"
            }),
            None,
            None,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(forged_bash.audit_status, "denied");

    wk_cluster.stop_background_tasks();
    let _ = stop_tx.send(());
}

#[tokio::test]
async fn three_node_peer_mesh_split_bind_remote_oauth_and_node_approval_e2e() {
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;
    use std::time::Duration;
    use waldo::cluster::ClusterManager;
    use waldo::cluster::crypto::NodeIdentity;
    use waldo::cluster::protocol::RemoteAdminAction;
    use waldo::config::{Config, WorkspaceProfile};
    use waldo::mcp::http::{build_cluster_only_router, build_mcp_only_router};

    // =========================================================================
    // 1. Node A: Headless Public VPS MCP Hub
    //    - `mcp_enabled = true`, `expose_local_workspaces = false` (zero VPS host files exposed!)
    //    - `management_enabled = false` (delegates all approvals to remote Management Node)
    //    - Split dual-listener: public MCP/OAuth port vs private VPN/mesh Cluster port
    // =========================================================================
    let pub_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pub_addr = pub_listener.local_addr().unwrap();
    let priv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let priv_addr = priv_listener.local_addr().unwrap();

    let mut vps_cfg = Config::default();
    vps_cfg.server.mcp_http_enabled = true;
    vps_cfg.server.mcp_stdio_enabled = true;
    vps_cfg.server.bind = pub_addr.to_string();
    vps_cfg.server.expose_local_workspaces = false;
    vps_cfg.workspaces.clear();
    vps_cfg.security.allowed_roots.clear();
    vps_cfg.oauth.enabled = true;
    vps_cfg.oauth.allow_dynamic_registration = true;
    vps_cfg.oauth.public_url = Some(format!("http://{pub_addr}"));
    vps_cfg.cluster.enabled = true;
    vps_cfg.cluster.node_id = "vps-mcp".to_string();
    vps_cfg.cluster.node_alias = "Public-VPS-MCP".to_string();
    vps_cfg.cluster.management_enabled = false;
    vps_cfg.cluster.accept_workers = true;
    vps_cfg.cluster.lan_discovery = false;
    vps_cfg.cluster.cluster_bind = Some(priv_addr.to_string());
    vps_cfg.cluster.cluster_allow_cidrs = vec!["127.0.0.0/8".to_string()];
    vps_cfg.validate().unwrap();

    let vps_reg =
        Arc::new(ToolRegistry::from_config(&vps_cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let vps_audit = Arc::new(AuditLogger::new(None));
    let (vps_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let vps_cluster = ClusterManager::new(
        &vps_cfg,
        Arc::new(vps_id),
        &[],
        vps_reg.clone(),
        vps_audit.clone(),
    );
    vps_reg.attach_cluster(Arc::downgrade(&vps_cluster));
    let vps_oauth = OAuthService::new(&vps_cfg.oauth, None, None, SecurityMode::ReadOnly, vec![]);
    vps_cluster.attach_oauth(Some(vps_oauth.clone()));
    let vps_dispatcher = Arc::new(McpDispatcher::new(vps_reg.clone(), vps_audit));

    let vps_pub_app = build_mcp_only_router(HttpState {
        dispatcher: vps_dispatcher.clone(),
        auth_token: None,
        oauth: Some(vps_oauth.clone()),
        security_mode: SecurityMode::ReadOnly,
        sessions: SessionStore::new(),
    });
    let vps_priv_app = build_cluster_only_router(vps_cluster.clone());

    // 1a. Verify split-listener physical isolation: `/cluster/tunnel` is NOT mounted on public MCP listener!
    let pub_tunnel_probe = vps_pub_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/cluster/tunnel")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pub_tunnel_probe.status(), StatusCode::NOT_FOUND);

    // 1b. Verify CIDR guard on private cluster listener blocks non-whitelisted IPs (`203.0.113.5`)!
    let mut blocked_cidr_req = Request::builder()
        .method("GET")
        .uri("/cluster/tunnel")
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(Body::empty())
        .unwrap();
    blocked_cidr_req.extensions_mut().insert(ConnectInfo(
        "203.0.113.5:41234".parse::<SocketAddr>().unwrap(),
    ));
    let blocked_cidr_resp = vps_priv_app
        .clone()
        .oneshot(blocked_cidr_req)
        .await
        .unwrap();
    assert_eq!(blocked_cidr_resp.status(), StatusCode::FORBIDDEN);

    // 1c. Verify Enrollment Lockdown: while `management_enabled = false` and 0 Managers are paired,
    // dynamic OAuth registration on the VPS is locked (`403 Forbidden`)!
    let locked_reg = vps_pub_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "client_name": "Stranger-Bot",
                        "redirect_uris": ["https://example.com/cb"],
                        "token_endpoint_auth_method": "none"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(locked_reg.status(), StatusCode::FORBIDDEN);

    let (stop_pub_tx, stop_pub_rx) = tokio::sync::oneshot::channel::<()>();
    let (stop_priv_tx, stop_priv_rx) = tokio::sync::oneshot::channel::<()>();
    let pub_srv = vps_pub_app.clone();
    tokio::spawn(async move {
        let _ = axum::serve(
            pub_listener,
            pub_srv.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = stop_pub_rx.await;
        })
        .await;
    });
    tokio::spawn(async move {
        let _ = axum::serve(
            priv_listener,
            vps_priv_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = stop_priv_rx.await;
        })
        .await;
    });

    // =========================================================================
    // 2. Node C: Ubuntu Laptop (GUI Management Node + Peer Worker, 0 inbound ports)
    // =========================================================================
    let laptop_tmp = TempDir::new().unwrap();
    std::fs::write(
        laptop_tmp.path().join("notes.md"),
        "ubuntu-laptop-workspace",
    )
    .unwrap();

    let mut laptop_cfg = Config::default();
    laptop_cfg.server.set_all_mcp_enabled(false);
    laptop_cfg.cluster.enabled = true;
    laptop_cfg.cluster.management_enabled = true;
    laptop_cfg.cluster.accept_workers = false;
    laptop_cfg.cluster.lan_discovery = false;
    laptop_cfg.cluster.node_id = "ubuntu-laptop".to_string();
    laptop_cfg.cluster.node_alias = "Ubuntu-Laptop".to_string();
    laptop_cfg.workspaces = vec![WorkspaceProfile {
        id: "laptop-ws".to_string(),
        alias: "Laptop Workspace".to_string(),
        path: laptop_tmp.path().to_path_buf(),
        mode: SecurityMode::WorkspaceWrite,
        require_git_repo_for_write: false,
    }];

    let laptop_reg = Arc::new(
        ToolRegistry::from_config(&laptop_cfg, Arc::new(FileMutationQueue::new())).unwrap(),
    );
    let (laptop_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let laptop_cluster = ClusterManager::new(
        &laptop_cfg,
        Arc::new(laptop_id),
        &[],
        laptop_reg.clone(),
        Arc::new(AuditLogger::new(None)),
    );
    laptop_reg.attach_cluster(Arc::downgrade(&laptop_cluster));
    let laptop_oauth = OAuthService::new(
        &laptop_cfg.oauth,
        None,
        None,
        SecurityMode::WorkspaceWrite,
        vec![],
    );
    laptop_cluster.attach_oauth(Some(laptop_oauth.clone()));

    // Pair two equal peers without assigning a legacy manager role.
    let mgmt_ticket = vps_cluster
        .mint_enrollment_ticket_with_options(
            300,
            Some(&format!("ws://{priv_addr}/cluster/tunnel")),
            Some(SecurityMode::WorkspaceWrite),
            false,
        )
        .unwrap();
    assert!(!mgmt_ticket.grant_management);

    let _ = laptop_cluster
        .add_upstream_from_ticket(&mgmt_ticket.join_uri, Some("VPS-Hub"), vec![])
        .unwrap();

    for _ in 0..60 {
        if !laptop_cluster.snapshot().managed_hubs.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert_eq!(laptop_cluster.snapshot().managed_hubs.len(), 1);
    assert!(vps_cluster.has_trusted_managers());
    assert!(vps_oauth.is_enrollment_open());

    // =========================================================================
    // 3. Node B: Intranet Server (Headless Pure Peer Worker, 0 inbound ports)
    //    - Ubuntu Laptop remotely mints a worker invite on VPS!
    //    - Intranet Server joins VPS -> Ubuntu Laptop receives SAS Airlock & signs approval!
    // =========================================================================
    let (_, minted_uri_opt, _) = laptop_cluster
        .send_remote_admin_action(
            "VPS-Hub",
            RemoteAdminAction::MintEnrollmentTicket {
                ttl_secs: 300,
                grant_management: false,
            },
        )
        .await
        .unwrap();
    let worker_join_uri = minted_uri_opt.expect("remote invite URI minted on VPS");

    let intra_tmp = TempDir::new().unwrap();
    std::fs::write(
        intra_tmp.path().join("service.rs"),
        "fn main() { /* intranet */ }",
    )
    .unwrap();

    let mut intra_cfg = Config::default();
    intra_cfg.server.set_all_mcp_enabled(false);
    intra_cfg.cluster.enabled = true;
    intra_cfg.cluster.management_enabled = false;
    intra_cfg.cluster.accept_workers = false;
    intra_cfg.cluster.lan_discovery = false;
    intra_cfg.cluster.node_id = "intranet-srv".to_string();
    intra_cfg.cluster.node_alias = "Intranet-Server".to_string();
    intra_cfg.workspaces = vec![WorkspaceProfile {
        id: "backend".to_string(),
        alias: "Intranet Backend".to_string(),
        path: intra_tmp.path().to_path_buf(),
        mode: SecurityMode::WorkspaceWrite,
        require_git_repo_for_write: false,
    }];

    let intra_reg = Arc::new(
        ToolRegistry::from_config(&intra_cfg, Arc::new(FileMutationQueue::new())).unwrap(),
    );
    let (intra_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let intra_cluster = ClusterManager::new(
        &intra_cfg,
        Arc::new(intra_id),
        &[],
        intra_reg.clone(),
        Arc::new(AuditLogger::new(None)),
    );

    intra_reg.attach_cluster(Arc::downgrade(&intra_cluster));
    let _ = intra_cluster
        .add_upstream_from_ticket(&worker_join_uri, Some("VPS-Hub"), vec![])
        .unwrap();

    // Wait for Intranet Server's SAS Airlock to appear on Ubuntu Laptop's synchronized Hub snapshot!
    let mut synced_sas = None;
    for _ in 0..60 {
        let lsnap = laptop_cluster.snapshot();
        if let Some(pa) = lsnap
            .managed_hubs
            .first()
            .and_then(|h| h.pending_airlocks.first())
        {
            synced_sas = Some(pa.sas_code.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let sas_code = synced_sas.expect("SAS Airlock pushed over reverse tunnel to Ubuntu Laptop");

    // Ubuntu Laptop signs & approves Intranet Server's pairing remotely!
    laptop_cluster
        .send_remote_admin_action(
            "VPS-Hub",
            RemoteAdminAction::ApproveNodeAirlock {
                target: sas_code,
                max_ceiling: SecurityMode::WorkspaceWrite,
                grant_management: false,
            },
        )
        .await
        .unwrap();

    // Wait for Peer Directory (PEX) on Ubuntu Laptop to show BOTH `ubuntu-laptop` and `intranet-srv` online!
    for _ in 0..60 {
        let lsnap = laptop_cluster.snapshot();
        let online_peers = lsnap
            .managed_hubs
            .first()
            .map(|h| h.peers.iter().filter(|p| p.online).count())
            .unwrap_or(0);
        if online_peers == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert_eq!(
        laptop_cluster.snapshot().managed_hubs[0]
            .peers
            .iter()
            .filter(|p| p.online)
            .count(),
        2
    );

    // =========================================================================
    // 4. Remote MCP OAuth 2.1 Approval Flow (Public AI Agent -> VPS -> Ubuntu Laptop Approval)
    // =========================================================================
    let reg_resp = vps_pub_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "client_name": "Claude-Remote",
                        "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                        "token_endpoint_auth_method": "none"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_resp.status(), StatusCode::CREATED);
    let reg_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(reg_resp.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let client_id = reg_json["client_id"].as_str().unwrap().to_string();

    let verifier = "pkce_verifier_secret_string_for_three_node_mesh_e2e_test_12345";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let auth_uri = format!(
        "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&state=xyz123",
        urlencoding_simple("https://claude.ai/api/mcp/auth_callback")
    );
    let auth_get_resp = vps_pub_app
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
    assert_eq!(auth_get_resp.status(), StatusCode::OK);

    // Wait for pending OAuth 2.1 request to arrive on Ubuntu Laptop over reverse E2EE tunnel!
    let mut remote_oauth_req = None;
    for _ in 0..60 {
        let lsnap = laptop_cluster.snapshot();
        if let Some(po) = lsnap
            .managed_hubs
            .first()
            .and_then(|h| h.pending_oauth_consents.first())
            .cloned()
        {
            remote_oauth_req = Some(po);
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let po = remote_oauth_req.expect("OAuth 2.1 pending request pushed to Ubuntu Laptop");
    assert_eq!(po.client_name.as_deref(), Some("Claude-Remote"));

    // Ubuntu Laptop signs & approves OAuth 2.1 consent by pairing_code!
    laptop_cluster
        .send_remote_admin_action(
            "VPS-Hub",
            RemoteAdminAction::ApproveOAuthConsent {
                target: po.pairing_code.clone(),
            },
        )
        .await
        .unwrap();

    // Poll `/oauth/authorize/poll` on VPS to retrieve authorization code redirect
    let poll_resp = vps_pub_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/oauth/authorize/poll?nonce={}", po.nonce))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let poll_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(poll_resp.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(poll_json["status"], "redirect");
    assert_eq!(poll_json["decision"], "approved");
    let redirect_loc = poll_json["location"].as_str().unwrap();
    let parsed_loc = url::Url::parse(redirect_loc).unwrap();
    let auth_code = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.to_string())
        .unwrap();

    // Exchange authorization code + PKCE verifier for Bearer access token on VPS
    let tok_body = format!(
        "grant_type=authorization_code&code={auth_code}&client_id={client_id}&redirect_uri={}&code_verifier={verifier}",
        urlencoding_simple("https://claude.ai/api/mcp/auth_callback")
    );
    let tok_resp = vps_pub_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(tok_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tok_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(tok_resp.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let access_token = tok_json["access_token"].as_str().unwrap().to_string();

    // =========================================================================
    // 5. Agent calls `/mcp` on Public VPS -> operates Intranet Server & Ubuntu Laptop
    //    while VPS host filesystem itself (`local`) is 100% hidden!
    // =========================================================================
    let call_mcp = |app: axum::Router, token: String, payload: Value| async move {
        app.oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("host", pub_addr.to_string())
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap()
    };

    let nodes_resp = call_mcp(
        vps_pub_app.clone(),
        access_token.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "list_nodes", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(nodes_resp.status(), StatusCode::OK);
    let nodes_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(nodes_resp.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let nodes_text = nodes_body["result"]["content"][0]["text"].as_str().unwrap();
    assert!(nodes_text.contains("intranet-srv"));
    assert!(nodes_text.contains("ubuntu-laptop"));
    assert!(
        !nodes_text.contains("\"nodeId\": \"local\""),
        "VPS local host node must not be exposed when expose_local_workspaces=false"
    );

    // Read file from Intranet Server over reverse E2EE tunnel
    let read_intra_resp = call_mcp(
        vps_pub_app.clone(),
        access_token.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "read",
                "arguments": {
                    "node": "intranet-srv",
                    "workspace": "backend",
                    "path": "service.rs"
                }
            }
        }),
    )
    .await;
    let read_intra_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(read_intra_resp.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        read_intra_json["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("intranet")
    );

    // Read file from Ubuntu Laptop over reverse E2EE tunnel
    let read_laptop_resp = call_mcp(
        vps_pub_app.clone(),
        access_token.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "read",
                "arguments": {
                    "node": "ubuntu-laptop",
                    "workspace": "laptop-ws",
                    "path": "notes.md"
                }
            }
        }),
    )
    .await;
    let read_laptop_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(read_laptop_resp.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        read_laptop_json["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("ubuntu-laptop-workspace")
    );

    // Hot-disable `mcp_server` -> `/mcp` returns 503 Service Unavailable while tunnels remain up!
    vps_dispatcher.set_mcp_enabled(false);
    let paused_resp = call_mcp(
        vps_pub_app.clone(),
        access_token.clone(),
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}),
    )
    .await;
    assert_eq!(paused_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    vps_dispatcher.set_mcp_enabled(true);

    // Remote OAuth token revocation from Ubuntu Laptop immediately invalidates Agent's Bearer token!
    laptop_cluster
        .send_remote_admin_action(
            "VPS-Hub",
            RemoteAdminAction::RevokeOAuthClientTokens {
                client_id: client_id.clone(),
            },
        )
        .await
        .unwrap();
    let revoked_resp = call_mcp(
        vps_pub_app.clone(),
        access_token,
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/list"}),
    )
    .await;
    assert_eq!(revoked_resp.status(), StatusCode::UNAUTHORIZED);

    let managed_client_id = "laptop-managed-client";
    laptop_cluster
        .send_remote_admin_action(
            "VPS-Hub",
            RemoteAdminAction::RegisterOAuthClient {
                client_id: managed_client_id.to_string(),
                client_secret: Some("remote-managed-secret".to_string()),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        vps_oauth.client_secret(managed_client_id).as_deref(),
        Some("remote-managed-secret")
    );
    assert!(
        vps_oauth
            .export_persisted_clients()
            .iter()
            .any(|client| client.client_id == managed_client_id
                && client.client_secret.as_deref() == Some("remote-managed-secret"))
    );

    let mut fixed_client_oauth_cfg = vps_cfg.oauth.clone();
    fixed_client_oauth_cfg.allow_dynamic_registration = false;
    vps_oauth.update_policy(&fixed_client_oauth_cfg);
    let dynamic_reg_resp = vps_pub_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "redirect_uris": ["https://gemini.google.com/"],
                        "token_endpoint_auth_method": "none"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dynamic_reg_resp.status(), StatusCode::FORBIDDEN);

    let managed_verifier = "pkce_verifier_for_management_node_issued_fixed_client_12345";
    let managed_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(managed_verifier.as_bytes()));
    let managed_auth_uri = format!(
        "/oauth/authorize?response_type=code&client_id={managed_client_id}&redirect_uri={}&code_challenge={managed_challenge}&code_challenge_method=S256&state=managed123",
        urlencoding_simple("https://gemini.google.com/")
    );
    let managed_auth_resp = vps_pub_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(managed_auth_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(managed_auth_resp.status(), StatusCode::OK);

    let duplicate = laptop_cluster
        .send_remote_admin_action(
            "VPS-Hub",
            RemoteAdminAction::RegisterOAuthClient {
                client_id: managed_client_id.to_string(),
                client_secret: None,
            },
        )
        .await;
    assert!(duplicate.is_err());

    laptop_cluster
        .send_remote_admin_action(
            "VPS-Hub",
            RemoteAdminAction::RemoveOAuthClient {
                client_id: managed_client_id.to_string(),
            },
        )
        .await
        .unwrap();
    assert!(vps_oauth.client_secret(managed_client_id).is_none());
    assert!(
        !vps_oauth
            .export_persisted_clients()
            .iter()
            .any(|client| client.client_id == managed_client_id)
    );

    let mut vps_peer_cfg = vps_cfg.clone();
    vps_peer_cfg.cluster.management_enabled = true;
    vps_cluster.reload_config(&vps_peer_cfg);
    let reverse_client_id = "vps-issued-laptop-client";
    vps_cluster
        .send_remote_admin_action(
            "Ubuntu-Laptop",
            RemoteAdminAction::RegisterOAuthClient {
                client_id: reverse_client_id.to_string(),
                client_secret: Some("reverse-peer-secret".to_string()),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        laptop_oauth.client_secret(reverse_client_id).as_deref(),
        Some("reverse-peer-secret")
    );
    assert!(
        vps_cluster
            .snapshot()
            .managed_hubs
            .iter()
            .any(|hub| hub.hub_node_id == "ubuntu-laptop")
    );
    vps_cluster
        .send_remote_admin_action(
            "Ubuntu-Laptop",
            RemoteAdminAction::RemoveOAuthClient {
                client_id: reverse_client_id.to_string(),
            },
        )
        .await
        .unwrap();
    assert!(laptop_oauth.client_secret(reverse_client_id).is_none());

    let laptop_config_path = laptop_tmp.path().join("remote-managed.toml");
    laptop_cluster.attach_config_path(laptop_config_path.clone());
    let remote_laptop_workspace = laptop_tmp.path().join("created-by-vps");
    vps_cluster
        .send_remote_admin_action(
            "Ubuntu-Laptop",
            RemoteAdminAction::CreateWorkspace {
                path: remote_laptop_workspace.display().to_string(),
                alias: Some("Remote Laptop Workspace".to_string()),
                mode: SecurityMode::WorkspaceWrite,
                require_git_repo_for_write: false,
            },
        )
        .await
        .unwrap();
    assert!(remote_laptop_workspace.is_dir());
    assert!(
        laptop_cluster
            .config_snapshot()
            .workspaces
            .iter()
            .any(|workspace| workspace.alias == "Remote Laptop Workspace")
    );
    assert!(
        Config::load_from_file(&laptop_config_path)
            .unwrap()
            .workspaces
            .iter()
            .any(|workspace| workspace.alias == "Remote Laptop Workspace")
    );

    vps_cluster
        .send_remote_admin_action(
            "Ubuntu-Laptop",
            RemoteAdminAction::SetMcpHttpEnabled { enabled: true },
        )
        .await
        .unwrap();
    assert!(laptop_cluster.config_snapshot().server.mcp_http_enabled);
    assert!(!laptop_cluster.config_snapshot().server.mcp_stdio_enabled);
    vps_cluster
        .send_remote_admin_action(
            "Ubuntu-Laptop",
            RemoteAdminAction::SetMcpStdioEnabled { enabled: true },
        )
        .await
        .unwrap();
    assert!(laptop_cluster.config_snapshot().server.mcp_http_enabled);
    assert!(laptop_cluster.config_snapshot().server.mcp_stdio_enabled);
    vps_cluster
        .send_remote_admin_action(
            "Ubuntu-Laptop",
            RemoteAdminAction::SetMcpHttpEnabled { enabled: false },
        )
        .await
        .unwrap();
    assert!(!laptop_cluster.config_snapshot().server.mcp_http_enabled);
    assert!(laptop_cluster.config_snapshot().server.mcp_stdio_enabled);
    vps_cluster
        .send_remote_admin_action(
            "Ubuntu-Laptop",
            RemoteAdminAction::SetMcpStdioEnabled { enabled: false },
        )
        .await
        .unwrap();
    assert!(!laptop_cluster.config_snapshot().server.mcp_http_enabled);
    assert!(!laptop_cluster.config_snapshot().server.mcp_stdio_enabled);
    assert!(
        laptop_cluster
            .config_snapshot()
            .server
            .expose_local_workspaces
    );
    vps_cluster
        .send_remote_admin_action(
            "Ubuntu-Laptop",
            RemoteAdminAction::SetLanDiscovery { enabled: true },
        )
        .await
        .unwrap();
    assert!(laptop_cluster.config_snapshot().cluster.lan_discovery);
    vps_cluster
        .send_remote_admin_action(
            "Ubuntu-Laptop",
            RemoteAdminAction::SetLanDiscovery { enabled: false },
        )
        .await
        .unwrap();

    let laptop_read = vps_reg
        .call_detailed_with_context(
            "read",
            json!({"node": "ubuntu-laptop", "workspace": "laptop-ws", "path": "notes.md"}),
            Some("vps-to-laptop"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(laptop_read.audit_status, "ok");
    assert!(
        serde_json::to_string(&laptop_read.output)
            .unwrap()
            .contains("ubuntu-laptop-workspace")
    );
    vps_cluster
        .send_remote_admin_action(
            "Ubuntu-Laptop",
            RemoteAdminAction::SetExposeLocalWorkspaces { enabled: false },
        )
        .await
        .unwrap();
    for _ in 0..80 {
        if vps_cluster
            .workers_snapshot()
            .iter()
            .find(|worker| worker.node_id == "ubuntu-laptop")
            .is_some_and(|worker| worker.workspaces.is_empty())
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        vps_cluster
            .workers_snapshot()
            .iter()
            .find(|worker| worker.node_id == "ubuntu-laptop")
            .is_some_and(|worker| worker.workspaces.is_empty())
    );
    vps_cluster
        .send_remote_admin_action(
            "Ubuntu-Laptop",
            RemoteAdminAction::SetExposeLocalWorkspaces { enabled: true },
        )
        .await
        .unwrap();
    for _ in 0..80 {
        if vps_cluster
            .workers_snapshot()
            .iter()
            .find(|worker| worker.node_id == "ubuntu-laptop")
            .is_some_and(|worker| !worker.workspaces.is_empty())
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    for _ in 0..80 {
        if laptop_cluster
            .mcp_workers_snapshot()
            .iter()
            .any(|worker| worker.node_id == "intranet-srv" && worker.online)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let intra_read = laptop_reg
        .call_detailed_with_context(
            "read",
            json!({"node": "intranet-srv", "workspace": "backend", "path": "service.rs"}),
            Some("laptop-to-intranet"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(intra_read.audit_status, "ok", "{:?}", intra_read.output);
    assert!(
        serde_json::to_string(&intra_read.output)
            .unwrap()
            .contains("intranet")
    );

    for _ in 0..80 {
        if intra_cluster
            .mcp_workers_snapshot()
            .iter()
            .any(|worker| worker.node_id == "ubuntu-laptop" && worker.online)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let reverse_read = intra_reg
        .call_detailed_with_context(
            "read",
            json!({"node": "ubuntu-laptop", "workspace": "laptop-ws", "path": "notes.md"}),
            Some("intranet-to-laptop"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(reverse_read.audit_status, "ok");
    assert!(
        serde_json::to_string(&reverse_read.output)
            .unwrap()
            .contains("ubuntu-laptop-workspace")
    );

    let vps_remote_workspace = laptop_tmp.path().join("vps-remote-workspace");
    laptop_cluster
        .send_remote_admin_action(
            "VPS-Hub",
            RemoteAdminAction::CreateWorkspace {
                path: vps_remote_workspace.display().to_string(),
                alias: Some("VPS Remote".to_string()),
                mode: SecurityMode::WorkspaceWrite,
                require_git_repo_for_write: false,
            },
        )
        .await
        .unwrap();
    std::fs::write(
        vps_remote_workspace.join("status.txt"),
        "vps-shared-workspace",
    )
    .unwrap();
    laptop_cluster
        .send_remote_admin_action(
            "VPS-Hub",
            RemoteAdminAction::SetExposeLocalWorkspaces { enabled: true },
        )
        .await
        .unwrap();
    for _ in 0..80 {
        if laptop_cluster
            .mcp_workers_snapshot()
            .iter()
            .any(|worker| worker.node_id == "vps-mcp" && !worker.workspaces.is_empty())
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let vps_read = laptop_reg
        .call_detailed_with_context(
            "read",
            json!({"node": "vps-mcp", "workspace": "VPS Remote", "path": "status.txt"}),
            Some("laptop-to-vps"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(vps_read.audit_status, "ok");
    assert!(
        serde_json::to_string(&vps_read.output)
            .unwrap()
            .contains("vps-shared-workspace")
    );

    laptop_cluster
        .send_remote_admin_action(
            "VPS-Hub",
            RemoteAdminAction::SetMcpEnabled { enabled: false },
        )
        .await
        .unwrap();
    let remotely_disabled = call_mcp(
        vps_pub_app.clone(),
        "revoked-token".to_string(),
        json!({"jsonrpc": "2.0", "id": 6, "method": "tools/list"}),
    )
    .await;
    assert_eq!(remotely_disabled.status(), StatusCode::SERVICE_UNAVAILABLE);
    laptop_cluster
        .send_remote_admin_action(
            "VPS-Hub",
            RemoteAdminAction::SetMcpEnabled { enabled: true },
        )
        .await
        .unwrap();
    let remotely_enabled = call_mcp(
        vps_pub_app.clone(),
        "revoked-token".to_string(),
        json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}),
    )
    .await;
    assert_eq!(remotely_enabled.status(), StatusCode::UNAUTHORIZED);
    laptop_cluster
        .send_remote_admin_action(
            "VPS-Hub",
            RemoteAdminAction::SetManagementEnabled { enabled: false },
        )
        .await
        .unwrap();
    assert!(!vps_cluster.config_snapshot().cluster.management_enabled);
    laptop_cluster
        .send_remote_admin_action(
            "VPS-Hub",
            RemoteAdminAction::SetManagementEnabled { enabled: true },
        )
        .await
        .unwrap();

    // Verify unified peer mesh snapshot deduplicates inbound, outbound, and relayed peers
    let vps_snap = vps_cluster.snapshot();
    assert_eq!(
        vps_snap.peers.len(),
        2,
        "Hub must list each direct peer once without workers/managed_hubs duplication"
    );
    assert!(
        vps_snap
            .peers
            .iter()
            .all(|p| p.online && p.capabilities.is_some() && p.admin_route_id.is_some())
    );

    let laptop_snap = laptop_cluster.snapshot();
    assert_eq!(
        laptop_snap.peers.len(),
        2,
        "Spoke must see both direct peer (vps-mcp) and relayed mesh peer (intranet-srv) in unified peers"
    );
    let vps_peer = laptop_snap
        .peers
        .iter()
        .find(|p| p.node_id == "vps-mcp")
        .expect("vps-mcp in laptop peers");
    assert!(vps_peer.online && !vps_peer.is_relayed);
    assert!(vps_peer.outbound_upstream_id.is_some());
    assert!(vps_peer.capabilities.is_some());
    assert!(vps_peer.admin_route_id.is_some());

    let intra_peer = laptop_snap
        .peers
        .iter()
        .find(|p| p.node_id == "intranet-srv")
        .expect("intranet-srv relayed in laptop peers");
    assert!(intra_peer.online && intra_peer.is_relayed);

    // Symmetric local ceiling control works on outbound peers too
    assert!(laptop_cluster.set_worker_ceiling("vps-mcp", SecurityMode::ReadOnly));
    assert_eq!(
        laptop_cluster
            .snapshot()
            .peers
            .into_iter()
            .find(|p| p.node_id == "vps-mcp")
            .unwrap()
            .max_ceiling,
        SecurityMode::ReadOnly
    );
    assert_eq!(
        laptop_cluster
            .mcp_workers_snapshot()
            .into_iter()
            .find(|w| w.node_id == "vps-mcp")
            .unwrap()
            .max_ceiling,
        SecurityMode::ReadOnly
    );

    // =========================================================================
    // 6. Unified Mesh OAuth Client Registry, Cross-Node Workspaces & Allowed MCP Nodes
    //    - Management node (`laptop_cluster`) registers a client once -> replicates
    //      across direct (`vps-mcp`) and multi-hop (`intranet-srv`) peers while
    //      issued tokens remain strictly node-local.
    //    - Cross-node `client_workspaces` and fine-grained `client_mcp_nodes`
    //      replicate mesh-wide and gate `/oauth/authorize` & Bearer verification.
    // =========================================================================
    use waldo::cluster::protocol::MeshOAuthSync;

    let vps_policy_tmp = TempDir::new().unwrap();
    vps_cluster.attach_config_path(vps_policy_tmp.path().join("vps-policy.toml"));
    let intra_policy_cfg_path = intra_tmp.path().join("intra-policy.toml");
    intra_cluster.attach_config_path(intra_policy_cfg_path);
    let intra_oauth = OAuthService::new(
        &intra_cfg.oauth,
        None,
        None,
        SecurityMode::WorkspaceWrite,
        vec![],
    );
    intra_cluster.attach_oauth(Some(intra_oauth.clone()));

    let mesh_client_id = "mesh-unified-agent-client";
    let mesh_client_secret = "mesh-shared-secret-999";
    let direct_sent = laptop_cluster
        .broadcast_mesh_oauth_sync(MeshOAuthSync::UpsertClient {
            client_id: mesh_client_id.to_string(),
            client_secret: Some(mesh_client_secret.to_string()),
        })
        .await;
    assert_eq!(direct_sent, 1);

    // Wait for multi-hop forwarding (`laptop -> vps -> intranet-srv`)
    for _ in 0..60 {
        if vps_oauth.client_secret(mesh_client_id).is_some()
            && intra_oauth.client_secret(mesh_client_id).is_some()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        vps_oauth.client_secret(mesh_client_id).as_deref(),
        Some(mesh_client_secret)
    );
    assert_eq!(
        intra_oauth.client_secret(mesh_client_id).as_deref(),
        Some(mesh_client_secret)
    );

    // Issue a real OAuth token on `vps-mcp` for the mesh-replicated client
    let mesh_verifier = "pkce_verifier_for_mesh_unified_client_entry_node_gate_12345";
    let mesh_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(mesh_verifier.as_bytes()));
    let mesh_auth_uri = format!(
        "/oauth/authorize?response_type=code&client_id={mesh_client_id}&redirect_uri={}&code_challenge={mesh_challenge}&code_challenge_method=S256&state=meshgate",
        urlencoding_simple("https://gemini.google.com/")
    );
    let init_auth = vps_pub_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&mesh_auth_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(init_auth.status(), StatusCode::OK);
    let pending_mesh = vps_oauth
        .snapshot()
        .pending_consents
        .into_iter()
        .find(|p| p.client_id == mesh_client_id)
        .expect("pending consent on VPS for mesh client");
    assert!(vps_oauth.approve_pending_consent(&pending_mesh.pairing_code));
    let poll_mesh = vps_pub_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/oauth/authorize/poll?nonce={}",
                    pending_mesh.nonce
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let poll_mesh_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(poll_mesh.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let mesh_code = url::Url::parse(poll_mesh_json["location"].as_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.to_string())
        .unwrap();
    let mesh_tok_body = format!(
        "grant_type=authorization_code&code={mesh_code}&client_id={mesh_client_id}&client_secret={mesh_client_secret}&redirect_uri={}&code_verifier={mesh_verifier}",
        urlencoding_simple("https://gemini.google.com/")
    );
    let mesh_tok_resp = vps_pub_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(mesh_tok_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mesh_tok_resp.status(), StatusCode::OK);
    let mesh_tok_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(mesh_tok_resp.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let mesh_access_token = mesh_tok_json["access_token"].as_str().unwrap().to_string();

    // Tokens remain strictly node-local on `vps_oauth` (never copied to laptop or intranet)
    assert_eq!(vps_oauth.snapshot().access_tokens.len(), 1);
    assert_eq!(laptop_oauth.snapshot().access_tokens.len(), 0);
    assert_eq!(intra_oauth.snapshot().access_tokens.len(), 0);

    // Broadcast cross-node workspace scope + restrict allowed MCP entry node to `ubuntu-laptop` only
    laptop_cluster
        .broadcast_mesh_oauth_sync(MeshOAuthSync::SetClientPolicy {
            client_id: mesh_client_id.to_string(),
            allowed_workspaces: vec!["intranet-srv/backend".to_string()],
            allowed_mcp_nodes: vec!["ubuntu-laptop".to_string()],
        })
        .await;
    for _ in 0..60 {
        if intra_cluster
            .config_snapshot()
            .client_mcp_nodes
            .contains_key(mesh_client_id)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        vps_cluster
            .config_snapshot()
            .client_workspaces
            .get(mesh_client_id)
            .cloned(),
        Some(vec!["intranet-srv/backend".to_string()])
    );
    assert_eq!(
        intra_cluster
            .config_snapshot()
            .client_workspaces
            .get(mesh_client_id)
            .cloned(),
        Some(vec!["intranet-srv/backend".to_string()])
    );
    assert!(
        !vps_oauth.is_client_allowed_on_this_node(mesh_client_id),
        "VPS MCP node must reject client restricted to ubuntu-laptop"
    );

    // Both `/oauth/authorize` and `/mcp` Bearer access are blocked on `vps-mcp`, while local token stays intact
    let blocked_on_vps = vps_pub_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&mesh_auth_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_on_vps.status(), StatusCode::FORBIDDEN);
    let blocked_bearer = call_mcp(
        vps_pub_app.clone(),
        mesh_access_token.clone(),
        json!({"jsonrpc": "2.0", "id": 81, "method": "tools/list"}),
    )
    .await;
    assert_eq!(blocked_bearer.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(vps_oauth.snapshot().access_tokens.len(), 1);

    // Grant `vps-mcp` as an allowed MCP entry node -> `/oauth/authorize` & existing local Bearer token work immediately
    laptop_cluster
        .broadcast_mesh_oauth_sync(MeshOAuthSync::SetClientPolicy {
            client_id: mesh_client_id.to_string(),
            allowed_workspaces: vec!["intranet-srv/backend".to_string()],
            allowed_mcp_nodes: vec!["ubuntu-laptop".to_string(), "vps-mcp".to_string()],
        })
        .await;
    assert!(vps_oauth.is_client_allowed_on_this_node(mesh_client_id));
    let allowed_on_vps = vps_pub_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&mesh_auth_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(allowed_on_vps.status(), StatusCode::OK);
    let allowed_bearer = call_mcp(
        vps_pub_app.clone(),
        mesh_access_token.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 82,
            "method": "tools/call",
            "params": { "name": "list_workspaces", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(allowed_bearer.status(), StatusCode::OK);
    let allowed_ws_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(allowed_bearer.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let ws_text = allowed_ws_body["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(ws_text.contains("intranet-srv/backend"));
    assert!(!ws_text.contains("ubuntu-laptop/laptop-ws"));

    // Mesh-wide token revocation & client deletion propagate across direct and multi-hop peers
    laptop_cluster
        .broadcast_mesh_oauth_sync(MeshOAuthSync::RevokeClientTokens {
            client_id: mesh_client_id.to_string(),
        })
        .await;
    assert_eq!(vps_oauth.snapshot().access_tokens.len(), 0);

    laptop_cluster
        .broadcast_mesh_oauth_sync(MeshOAuthSync::RemoveClient {
            client_id: mesh_client_id.to_string(),
        })
        .await;
    for _ in 0..60 {
        if vps_oauth.client_secret(mesh_client_id).is_none()
            && intra_oauth.client_secret(mesh_client_id).is_none()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(vps_oauth.client_secret(mesh_client_id).is_none());
    assert!(intra_oauth.client_secret(mesh_client_id).is_none());

    // =========================================================================
    // 7. Code Review Regressions:
    //    (a) Multi-hop `max_ceiling` clamping (`ubuntu-laptop -> vps-mcp -> intranet-srv`):
    //        lowering `ubuntu-laptop`'s ceiling on relay `vps-mcp` to `ReadOnly` blocks
    //        `write` on `intranet-srv` even though `vps-mcp <-> intranet-srv` is `WorkspaceWrite`.
    //    (b) Target-node `client_workspaces` Worker Sovereignty defense-in-depth over tunnel.
    //    (c) Late-joining / reconnecting peer automatic Mesh OAuth client + policy catch-up.
    // =========================================================================
    assert!(vps_cluster.set_worker_ceiling("ubuntu-laptop", SecurityMode::ReadOnly));
    let multihop_read = laptop_cluster
        .call_remote_tool(
            "intranet-srv",
            "read",
            json!({"workspace": "backend", "path": "service.rs"}),
            None,
            None,
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert_eq!(multihop_read.0.audit_status, "ok");

    let multihop_write_blocked = laptop_cluster
        .call_remote_tool(
            "intranet-srv",
            "write",
            json!({"workspace": "backend", "path": "pwned.txt", "content": "nope"}),
            None,
            None,
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert_eq!(multihop_write_blocked.0.audit_status, "denied");
    assert!(!intra_tmp.path().join("pwned.txt").exists());

    // Restore `WorkspaceWrite` on relay, then test target-node `client_workspaces` defense-in-depth
    assert!(vps_cluster.set_worker_ceiling("ubuntu-laptop", SecurityMode::WorkspaceWrite));
    laptop_cluster
        .broadcast_mesh_oauth_sync(MeshOAuthSync::SetClientPolicy {
            client_id: "scoped-only-laptop".to_string(),
            allowed_workspaces: vec!["ubuntu-laptop/laptop-ws".to_string()],
            allowed_mcp_nodes: vec![],
        })
        .await;
    for _ in 0..60 {
        if intra_cluster
            .config_snapshot()
            .client_workspaces
            .contains_key("scoped-only-laptop")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let worker_sovereignty_denied = vps_cluster
        .call_remote_tool(
            "intranet-srv",
            "read",
            json!({"workspace": "backend", "path": "service.rs"}),
            None,
            Some("scoped-only-laptop"),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert_eq!(worker_sovereignty_denied.0.audit_status, "denied");

    // Pre-seed a mesh client + secret + policy while a 4th peer (`late-node`) is offline,
    // then join `late-node` -> verify automatic catch-up reconciliation!
    let catchup_cid = "preexisting-mesh-client";
    vps_oauth
        .upsert_client(
            catchup_cid.to_string(),
            Some("catchup-secret-777".to_string()),
            None,
        )
        .unwrap();
    let mut vps_catchup_cfg = vps_cluster.config_snapshot();
    vps_catchup_cfg.client_mcp_nodes.insert(
        catchup_cid.to_string(),
        vec!["vps-mcp".to_string(), "late-node".to_string()],
    );
    vps_cluster.reload_config(&vps_catchup_cfg);

    let late_ticket = vps_cluster
        .mint_enrollment_ticket_with_options(
            300,
            Some(&format!("ws://{priv_addr}/cluster/tunnel")),
            Some(SecurityMode::ReadOnly),
            false,
        )
        .unwrap();
    let late_tmp = TempDir::new().unwrap();
    let mut late_cfg = Config::default();
    late_cfg.server.set_all_mcp_enabled(false);
    late_cfg.cluster.enabled = true;
    late_cfg.cluster.management_enabled = false;
    late_cfg.cluster.accept_workers = false;
    late_cfg.cluster.lan_discovery = false;
    late_cfg.cluster.node_id = "late-node".to_string();
    late_cfg.cluster.node_alias = "Late-Joining-Node".to_string();
    late_cfg.workspaces = vec![WorkspaceProfile {
        id: "late-ws".to_string(),
        alias: "Late WS".to_string(),
        path: late_tmp.path().to_path_buf(),
        mode: SecurityMode::ReadOnly,
        require_git_repo_for_write: false,
    }];
    let late_reg =
        Arc::new(ToolRegistry::from_config(&late_cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let (late_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let late_cluster = ClusterManager::new(
        &late_cfg,
        Arc::new(late_id),
        &[],
        late_reg.clone(),
        Arc::new(AuditLogger::new(None)),
    );
    late_cluster.attach_config_path(late_tmp.path().join("late.toml"));
    let late_oauth = OAuthService::new(&late_cfg.oauth, None, None, SecurityMode::ReadOnly, vec![]);
    late_cluster.attach_oauth(Some(late_oauth.clone()));
    let _ = late_cluster
        .add_upstream_from_ticket(&late_ticket.join_uri, Some("VPS-Hub"), vec![])
        .unwrap();

    for _ in 0..80 {
        if late_oauth.client_secret(catchup_cid).is_some()
            && late_cluster
                .config_snapshot()
                .client_mcp_nodes
                .contains_key(catchup_cid)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_eq!(
        late_oauth.client_secret(catchup_cid).as_deref(),
        Some("catchup-secret-777")
    );
    assert_eq!(
        late_cluster
            .config_snapshot()
            .client_mcp_nodes
            .get(catchup_cid)
            .cloned(),
        Some(vec!["vps-mcp".to_string(), "late-node".to_string()])
    );
    late_cluster.stop_background_tasks();

    intra_cluster.stop_background_tasks();
    laptop_cluster.stop_background_tasks();
    vps_cluster.stop_background_tasks();
    let _ = stop_pub_tx.send(());
    let _ = stop_priv_tx.send(());
}

#[tokio::test]
async fn review_round3_security_reusability_and_state_consistency_regressions() {
    use std::net::SocketAddr;
    use std::time::Duration;
    use waldo::cluster::crypto::NodeIdentity;
    use waldo::cluster::{ClusterManager, UpstreamPhase};
    use waldo::config::{Config, WorkspaceProfile};
    use waldo::mcp::http::build_cluster_only_router;

    // -------------------------------------------------------------------------
    // 1. `expose_local_workspaces = false` drops stale `local` bindings, hides
    //    `local` node queries, and isolates `security_mode()` from local Full ws.
    // -------------------------------------------------------------------------
    let tmp = TempDir::new().unwrap();
    let ws_dir = tmp.path().join("local-repo");
    std::fs::create_dir_all(&ws_dir).unwrap();
    std::fs::write(ws_dir.join("a.txt"), "secret-host-file").unwrap();

    let mut cfg = Config::default();
    cfg.server.expose_local_workspaces = true;
    cfg.workspaces = vec![WorkspaceProfile {
        id: "local-repo".to_string(),
        alias: "LocalRepo".to_string(),
        path: ws_dir.clone(),
        mode: SecurityMode::Full,
        require_git_repo_for_write: false,
    }];
    cfg.ensure_workspaces_populated();

    let reg = ToolRegistry::from_config(&cfg, Arc::new(FileMutationQueue::new())).unwrap();
    assert_eq!(reg.security_mode(), SecurityMode::Full);
    let sel_ok = reg
        .call_detailed_with_context(
            "select_workspace",
            json!({"node": "local", "workspace": "local-repo"}),
            Some("sess-1"),
            Some("client-a"),
        )
        .await
        .unwrap();
    assert_eq!(sel_ok.audit_status, "ok");
    assert!(reg.session_coordinate("sess-1").is_some());
    assert!(reg.client_fallback_coordinate("client-a").is_some());

    // Hot-toggle `expose_local_workspaces = false` -> clears `local` session & fallback bindings,
    // drops effective MCP `security_mode()` to `ReadOnly`, and treats `node: "local"` as unknown!
    cfg.server.expose_local_workspaces = false;
    reg.reload_from_config(&cfg).unwrap();
    assert_eq!(reg.security_mode(), SecurityMode::ReadOnly);
    assert!(reg.session_coordinate("sess-1").is_none());
    assert!(reg.client_fallback_coordinate("client-a").is_none());

    let probe_local = reg
        .call_detailed_with_context(
            "read",
            json!({"node": "local", "workspace": "local-repo", "path": "a.txt"}),
            Some("sess-1"),
            Some("client-a"),
        )
        .await
        .unwrap();
    assert_eq!(probe_local.audit_status, "denied");
    assert!(first_text(&probe_local.output).contains("No workspaces are currently available"));

    // Yet Worker-side `call_local_only_with_context` continues serving exposed worker workspaces!
    let worker_local = reg
        .call_local_only_with_context(
            "read",
            json!({"workspace": "local-repo", "path": "a.txt"}),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(worker_local.audit_status, "ok");
    assert!(first_text(&worker_local.output).contains("secret-host-file"));

    // -------------------------------------------------------------------------
    // 2. Delegated OAuth Hub (`local_management_enabled = false`) omits CLI
    //    `<details>` form from HTML and blocks web pairing_code self-approval.
    // -------------------------------------------------------------------------
    let oauth_cfg = OAuthConfig {
        enabled: true,
        client_id: Some("delegated-client".to_string()),
        ..OAuthConfig::default()
    };
    let oauth_svc = OAuthService::new(&oauth_cfg, None, None, SecurityMode::ReadOnly, vec![]);
    oauth_svc.set_local_management_enabled(false);
    oauth_svc.set_enrollment_open(true);

    let app = build_router(HttpState {
        dispatcher: Arc::new(McpDispatcher::new(
            Arc::new(reg),
            Arc::new(AuditLogger::new(None)),
        )),
        auth_token: None,
        oauth: Some(oauth_svc.clone()),
        security_mode: SecurityMode::ReadOnly,
        sessions: SessionStore::new(),
    });
    let verifier = "v".repeat(48);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let get_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id=delegated-client&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256",
                    urlencoding_simple("https://example.com/cb")
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let html = String::from_utf8(
        axum::body::to_bytes(get_resp.into_body(), 64 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        !html.contains("<input id=\"w-cli-input\"") && !html.contains("<details"),
        "Delegated Hub with local_management_enabled=false must not render terminal token form"
    );

    // -------------------------------------------------------------------------
    // 3. `ActiveInviteInfo.grant_management` never cross-contaminates across
    //    invites, and an already-paired non-manager worker presenting a
    //    non-pre-approved `grant_management` ticket MUST enter SAS Airlock!
    // -------------------------------------------------------------------------
    let hub_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = hub_listener.local_addr().unwrap();
    let mut hub_cfg = Config::default();
    hub_cfg.server.expose_local_workspaces = false;
    hub_cfg.workspaces.clear();
    hub_cfg.security.allowed_roots.clear();
    hub_cfg.cluster.node_id = "hub".to_string();
    hub_cfg.cluster.node_alias = "Hub".to_string();
    hub_cfg.cluster.lan_discovery = false;
    hub_cfg.cluster.cluster_bind = Some(hub_addr.to_string());

    let hub_reg =
        Arc::new(ToolRegistry::from_config(&hub_cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let (hub_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let hub_cluster = ClusterManager::new(
        &hub_cfg,
        Arc::new(hub_id),
        &[],
        hub_reg.clone(),
        Arc::new(AuditLogger::new(None)),
    );
    hub_reg.attach_cluster(Arc::downgrade(&hub_cluster));

    // Mint a manager invite, then a regular worker invite -> `active_invite.grant_management` MUST be false!
    let _mgmt_inv = hub_cluster
        .mint_enrollment_ticket_with_options(300, None, None, true)
        .unwrap();
    assert!(
        hub_cluster
            .snapshot()
            .active_invite
            .unwrap()
            .grant_management
    );
    let normal_inv = hub_cluster
        .mint_enrollment_ticket_with_options(300, None, Some(SecurityMode::ReadOnly), false)
        .unwrap();
    let normal_ui_inv = hub_cluster
        .mint_enrollment_ticket_with_options(300, None, None, false)
        .unwrap();
    assert_eq!(
        hub_cluster
            .snapshot()
            .active_invite
            .as_ref()
            .unwrap()
            .join_uri,
        normal_ui_inv.join_uri
    );
    assert!(
        !hub_cluster
            .snapshot()
            .active_invite
            .unwrap()
            .grant_management
    );

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let hub_app = build_cluster_only_router(hub_cluster.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            hub_listener,
            hub_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = stop_rx.await;
        })
        .await;
    });

    // Connect a normal worker using pre-approved `normal_inv` (`is_manager == false`)
    let mut wk_cfg = Config {
        workspaces: vec![WorkspaceProfile {
            id: "w1".to_string(),
            alias: "W1".to_string(),
            path: ws_dir,
            mode: SecurityMode::ReadOnly,
            require_git_repo_for_write: false,
        }],
        ..Config::default()
    };
    wk_cfg.ensure_workspaces_populated();
    wk_cfg.cluster.node_id = "peer-one".to_string();
    wk_cfg.cluster.node_alias = "PeerOne".to_string();
    wk_cfg.cluster.lan_discovery = false;
    let wk_reg =
        Arc::new(ToolRegistry::from_config(&wk_cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let (wk_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let wk_cluster = ClusterManager::new(
        &wk_cfg,
        Arc::new(wk_id),
        &[],
        wk_reg,
        Arc::new(AuditLogger::new(None)),
    );
    wk_cluster
        .add_upstream_from_ticket(&normal_inv.join_uri, Some("Hub"), vec!["w1".to_string()])
        .unwrap();

    for _ in 0..80 {
        if hub_cluster
            .workers_snapshot()
            .iter()
            .any(|w| w.node_id == "peer-one" && w.online && !w.is_manager)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        hub_cluster
            .workers_snapshot()
            .iter()
            .any(|w| w.node_id == "peer-one" && !w.is_manager)
    );

    // Now mint a NON-pre-approved `grant_management = true` ticket (`--grant-management` WITHOUT `--pre-approve`)
    // and have the ALREADY-trusted `peer-one` attempt to claim it: MUST stop in SAS Airlock (NOT auto-promote!).
    let non_pre_mgmt_inv = hub_cluster
        .mint_enrollment_ticket_with_options(300, None, None, true)
        .unwrap();
    wk_cluster
        .add_upstream_from_ticket(
            &non_pre_mgmt_inv.join_uri,
            Some("Hub"),
            vec!["w1".to_string()],
        )
        .unwrap();

    let mut saw_airlock = false;
    for _ in 0..80 {
        let snap = hub_cluster.snapshot();
        if snap
            .pending_airlocks
            .iter()
            .any(|a| a.grant_management_requested)
        {
            saw_airlock = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        saw_airlock,
        "Already-trusted non-manager worker MUST enter SAS Airlock for non-pre-approved manager elevation"
    );
    assert!(
        !hub_cluster.workers_snapshot()[0].is_manager,
        "Worker must NOT gain manager role before human SAS Airlock approval"
    );
    assert!(matches!(
        wk_cluster.snapshot().upstreams[0].phase,
        UpstreamPhase::WaitingSasApproval { .. }
    ));

    // Once approved in SAS Airlock, `peer-one` is promoted in-place (preserving `node_id == "peer-one"`!)
    let sas = hub_cluster.snapshot().pending_airlocks[0].sas_code.clone();
    hub_cluster
        .approve_pending_airlock_with_role(&sas, SecurityMode::WorkspaceWrite, true)
        .unwrap();
    for _ in 0..80 {
        let workers = hub_cluster.workers_snapshot();
        if workers.len() == 1
            && workers[0].node_id == "peer-one"
            && workers[0].is_manager
            && workers[0].online
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let final_workers = hub_cluster.workers_snapshot();
    assert_eq!(final_workers.len(), 1);
    assert_eq!(final_workers[0].node_id, "peer-one");
    assert!(final_workers[0].is_manager);

    wk_cluster.stop_background_tasks();
    hub_cluster.stop_background_tasks();
    let _ = stop_tx.send(());
}

fn urlencoding_simple(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[tokio::test]
async fn mcp_http_and_stdio_switches_operate_independently() {
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;
    use waldo::cluster::{ClusterManager, crypto::NodeIdentity};
    use waldo::config::{Config, WorkspaceProfile};
    use waldo::file_queue::FileMutationQueue;
    use waldo::mcp::http::{HttpState, SessionStore, build_router};

    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("hello.txt"), "split-mcp-ok").unwrap();

    let mut cfg = Config::default();
    cfg.server.mcp_http_enabled = false;
    cfg.server.mcp_stdio_enabled = true;
    cfg.server.allow_unauthenticated = false;
    cfg.cluster.enabled = true;
    cfg.cluster.lan_discovery = false;
    cfg.workspaces = vec![WorkspaceProfile {
        id: "demo".to_string(),
        alias: "Demo".to_string(),
        path: tmp.path().to_path_buf(),
        mode: SecurityMode::ReadOnly,
        require_git_repo_for_write: false,
    }];

    let reg =
        Arc::new(ToolRegistry::from_config(&cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let audit = Arc::new(AuditLogger::from_config(&cfg.audit));
    let (identity, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let local_admin_token = identity.local_admin_token().to_string();
    let cluster = ClusterManager::new(&cfg, Arc::new(identity), &[], reg.clone(), audit.clone());
    reg.attach_cluster(Arc::downgrade(&cluster));

    let dispatcher = Arc::new(McpDispatcher::new(reg, audit));
    dispatcher.set_mcp_http_enabled(false);
    dispatcher.set_mcp_stdio_enabled(true);
    cluster.attach_dispatcher(Arc::downgrade(&dispatcher));

    let app = build_router(HttpState {
        dispatcher: dispatcher.clone(),
        auth_token: Some("http-bearer-secret".to_string()),
        oauth: None,
        security_mode: SecurityMode::ReadOnly,
        sessions: SessionStore::new(),
    });

    // 1. HTTP MCP is OFF while Stdio MCP is ON:
    //    - HTTP POST /mcp returns 503 Service Unavailable
    //    - Loopback Stdio bridge returns 200 OK with tools/list
    let http_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Bearer http-bearer-secret")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
                        .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(http_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    let loopback: SocketAddr = "127.0.0.1:54321".parse().unwrap();
    let mut stdio_req = Request::builder()
        .method("POST")
        .uri("/cluster/local-admin/stdio-mcp")
        .header("authorization", format!("Bearer {local_admin_token}"))
        .header("content-type", "application/json")
        .header("x-waldo-stdio-session", "stdio:test-1")
        .body(Body::from(
            serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
                .unwrap(),
        ))
        .unwrap();
    stdio_req.extensions_mut().insert(ConnectInfo(loopback));
    let stdio_resp = app.clone().oneshot(stdio_req).await.unwrap();
    assert_eq!(stdio_resp.status(), StatusCode::OK);
    let stdio_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(stdio_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(stdio_json["result"]["tools"].is_array());

    // 2. Flip HTTP MCP ON and Stdio MCP OFF:
    //    - HTTP POST /mcp now succeeds (200 OK)
    //    - Loopback Stdio bridge returns JSON-RPC error -32000 (Stdio disabled)
    dispatcher.set_mcp_http_enabled(true);
    dispatcher.set_mcp_stdio_enabled(false);

    let http_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Bearer http-bearer-secret")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}))
                        .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(http_ok.status(), StatusCode::OK);

    let mut stdio_blocked_req = Request::builder()
        .method("POST")
        .uri("/cluster/local-admin/stdio-mcp")
        .header("authorization", format!("Bearer {local_admin_token}"))
        .header("content-type", "application/json")
        .header("x-waldo-stdio-session", "stdio:test-1")
        .body(Body::from(
            serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}))
                .unwrap(),
        ))
        .unwrap();
    stdio_blocked_req
        .extensions_mut()
        .insert(ConnectInfo(loopback));
    let stdio_blocked = app.clone().oneshot(stdio_blocked_req).await.unwrap();
    assert_eq!(stdio_blocked.status(), StatusCode::OK);
    let blocked_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(stdio_blocked.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(blocked_json["error"]["code"], -32000);
    assert!(
        blocked_json["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("Stdio MCP")
    );
}

#[tokio::test]
async fn test_remote_admin_remove_workspace_and_live_node_alias_edit_across_mesh() {
    use std::net::SocketAddr;
    use std::time::Duration;
    use waldo::cluster::ClusterManager;
    use waldo::cluster::crypto::NodeIdentity;
    use waldo::cluster::protocol::RemoteAdminAction;
    use waldo::config::{Config, WorkspaceProfile};
    use waldo::mcp::http::build_cluster_only_router;

    let tmp = tempfile::TempDir::new().unwrap();
    let hub_ws = tmp.path().join("hub-ws");
    let wk_ws1 = tmp.path().join("wk-ws1");
    let wk_ws2 = tmp.path().join("wk-ws2");
    std::fs::create_dir_all(&hub_ws).unwrap();
    std::fs::create_dir_all(&wk_ws1).unwrap();
    std::fs::create_dir_all(&wk_ws2).unwrap();

    let hub_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = hub_listener.local_addr().unwrap();
    let hub_cfg_path = tmp.path().join("hub-waldo.toml");
    let mut hub_cfg = Config {
        workspaces: vec![WorkspaceProfile {
            id: "hub-ws".to_string(),
            alias: "HubWS".to_string(),
            path: hub_ws,
            mode: SecurityMode::WorkspaceWrite,
            require_git_repo_for_write: false,
        }],
        ..Config::default()
    };
    hub_cfg.ensure_workspaces_populated();
    hub_cfg.cluster.node_id = "hub-node".to_string();
    hub_cfg.cluster.node_alias = "Hub-Original".to_string();
    hub_cfg.cluster.management_enabled = true;
    hub_cfg.cluster.lan_discovery = false;
    hub_cfg.cluster.cluster_bind = Some(hub_addr.to_string());
    hub_cfg.save_to_file(&hub_cfg_path).unwrap();

    let hub_reg =
        Arc::new(ToolRegistry::from_config(&hub_cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let (hub_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let hub_cluster = ClusterManager::new(
        &hub_cfg,
        Arc::new(hub_id),
        &[],
        hub_reg.clone(),
        Arc::new(AuditLogger::new(None)),
    );
    hub_cluster.attach_config_path(hub_cfg_path.clone());
    hub_reg.attach_cluster(Arc::downgrade(&hub_cluster));

    let invite = hub_cluster
        .mint_enrollment_ticket_with_options(300, None, Some(SecurityMode::Full), true)
        .unwrap();

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let hub_app = build_cluster_only_router(hub_cluster.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            hub_listener,
            hub_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = stop_rx.await;
        })
        .await;
    });

    let wk_cfg_path = tmp.path().join("wk-waldo.toml");
    let mut wk_cfg = Config {
        workspaces: vec![WorkspaceProfile {
            id: "wk-ws1".to_string(),
            alias: "PrimaryWS".to_string(),
            path: wk_ws1,
            mode: SecurityMode::WorkspaceWrite,
            require_git_repo_for_write: false,
        }],
        ..Config::default()
    };
    wk_cfg.ensure_workspaces_populated();
    wk_cfg.cluster.node_id = "worker-box".to_string();
    wk_cfg.cluster.node_alias = "Worker-Original".to_string();
    wk_cfg.cluster.management_enabled = true;
    wk_cfg.cluster.lan_discovery = false;
    wk_cfg.save_to_file(&wk_cfg_path).unwrap();

    let wk_reg =
        Arc::new(ToolRegistry::from_config(&wk_cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let (wk_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let wk_cluster = ClusterManager::new(
        &wk_cfg,
        Arc::new(wk_id),
        &[],
        wk_reg.clone(),
        Arc::new(AuditLogger::new(None)),
    );
    wk_cluster.attach_config_path(wk_cfg_path.clone());
    wk_reg.attach_cluster(Arc::downgrade(&wk_cluster));
    wk_cluster
        .add_upstream_from_ticket(&invite.join_uri, Some("Hub-Original"), Vec::new())
        .unwrap();

    // Wait for mutual E2EE tunnel & ManagementStateSync in both directions
    for _ in 0..80 {
        let hub_ready = hub_cluster
            .snapshot()
            .peers
            .iter()
            .any(|p| p.node_id == "worker-box" && p.online && p.admin_route_id.is_some());
        let wk_ready = wk_cluster
            .snapshot()
            .peers
            .iter()
            .any(|p| p.node_id == "hub-node" && p.online && p.admin_route_id.is_some());
        if hub_ready && wk_ready {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 1. Add a 2nd workspace on Worker remotely, then remove it via RemoteAdminAction::RemoveWorkspace
    hub_cluster
        .send_remote_admin_action(
            "worker-box",
            RemoteAdminAction::CreateWorkspace {
                path: wk_ws2.display().to_string(),
                alias: Some("TempWS".to_string()),
                mode: SecurityMode::ReadOnly,
                require_git_repo_for_write: false,
            },
        )
        .await
        .unwrap();
    for _ in 0..60 {
        if hub_cluster
            .snapshot()
            .peers
            .iter()
            .find(|p| p.node_id == "worker-box")
            .is_some_and(|p| p.workspaces.len() == 2)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(wk_cluster.config_snapshot().workspaces.len(), 2);

    hub_cluster
        .send_remote_admin_action(
            "worker-box",
            RemoteAdminAction::RemoveWorkspace {
                workspace_id: "tempws".to_string(),
            },
        )
        .await
        .unwrap();
    for _ in 0..60 {
        if hub_cluster
            .snapshot()
            .peers
            .iter()
            .find(|p| p.node_id == "worker-box")
            .is_some_and(|p| p.workspaces.len() == 1)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(wk_cluster.config_snapshot().workspaces.len(), 1);
    assert_eq!(
        Config::load_from_file(&wk_cfg_path)
            .unwrap()
            .workspaces
            .len(),
        1
    );

    // Removing the last remaining workspace on a node must be rejected cleanly
    let last_ws_err = hub_cluster
        .send_remote_admin_action(
            "worker-box",
            RemoteAdminAction::RemoveWorkspace {
                workspace_id: "wk-ws1".to_string(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        last_ws_err
            .to_string()
            .contains("keep at least one workspace")
    );
    assert_eq!(wk_cluster.config_snapshot().workspaces.len(), 1);

    // 2. Rename Worker node remotely from Hub -> Worker's waldo.toml AND Hub's peer snapshot update live!
    hub_cluster
        .send_remote_admin_action(
            "worker-box",
            RemoteAdminAction::SetNodeAlias {
                alias: "Edge-Bot-223".to_string(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        Config::load_from_file(&wk_cfg_path)
            .unwrap()
            .cluster
            .node_alias,
        "Edge-Bot-223"
    );
    for _ in 0..60 {
        if hub_cluster
            .snapshot()
            .peers
            .iter()
            .find(|p| p.node_id == "worker-box")
            .is_some_and(|p| p.alias == "Edge-Bot-223")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        hub_cluster
            .snapshot()
            .peers
            .iter()
            .find(|p| p.node_id == "worker-box")
            .unwrap()
            .alias,
        "Edge-Bot-223"
    );

    // 3. Rename Hub node remotely from Worker -> Hub's waldo.toml AND Worker's outbound peer snapshot update live!
    wk_cluster
        .send_remote_admin_action(
            "hub-node",
            RemoteAdminAction::SetNodeAlias {
                alias: "Core-Gateway".to_string(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        Config::load_from_file(&hub_cfg_path)
            .unwrap()
            .cluster
            .node_alias,
        "Core-Gateway"
    );
    for _ in 0..60 {
        if wk_cluster
            .snapshot()
            .peers
            .iter()
            .find(|p| p.node_id == "hub-node")
            .is_some_and(|p| p.alias == "Core-Gateway")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        wk_cluster
            .snapshot()
            .peers
            .iter()
            .find(|p| p.node_id == "hub-node")
            .unwrap()
            .alias,
        "Core-Gateway"
    );

    wk_cluster.stop_background_tasks();
    let _ = stop_tx.send(());
}

#[tokio::test]
async fn test_star_into_laptop_self_heals_direct_p2p_mesh_when_laptop_shuts_down() {
    use std::net::SocketAddr;
    use std::time::Duration;
    use waldo::cluster::ClusterManager;
    use waldo::cluster::crypto::NodeIdentity;
    use waldo::config::{Config, WorkspaceProfile};
    use waldo::mcp::http::build_cluster_only_router;

    let tmp = tempfile::TempDir::new().unwrap();
    let laptop_ws = tmp.path().join("laptop-ws");
    let worker_ws = tmp.path().join("worker-ws");
    std::fs::create_dir_all(&laptop_ws).unwrap();
    std::fs::create_dir_all(&worker_ws).unwrap();
    std::fs::write(laptop_ws.join("laptop.txt"), "from-laptop").unwrap();
    std::fs::write(worker_ws.join("server.txt"), "from-work-server-alive").unwrap();

    // =========================================================================
    // 1. Laptop GUI Management Node (`haoran-ubuntu` equivalent)
    // =========================================================================
    let laptop_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let laptop_addr = laptop_listener.local_addr().unwrap();
    let laptop_cfg_path = tmp.path().join("laptop.toml");
    let mut laptop_cfg = Config {
        workspaces: vec![WorkspaceProfile {
            id: "waldo".to_string(),
            alias: "Waldo".to_string(),
            path: laptop_ws,
            mode: SecurityMode::Full,
            require_git_repo_for_write: false,
        }],
        ..Config::default()
    };
    laptop_cfg.server.set_all_mcp_enabled(false);
    laptop_cfg.server.bind = laptop_addr.to_string();
    laptop_cfg.cluster.enabled = true;
    laptop_cfg.cluster.node_id = "haoran-ubuntu".to_string();
    laptop_cfg.cluster.node_alias = "haoran-ubuntu".to_string();
    laptop_cfg.cluster.management_enabled = true;
    laptop_cfg.cluster.accept_workers = true;
    laptop_cfg.cluster.lan_discovery = false;
    laptop_cfg.save_to_file(&laptop_cfg_path).unwrap();

    let laptop_reg = Arc::new(
        ToolRegistry::from_config(&laptop_cfg, Arc::new(FileMutationQueue::new())).unwrap(),
    );
    let (laptop_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let laptop_cluster = ClusterManager::new(
        &laptop_cfg,
        Arc::new(laptop_id),
        &[],
        laptop_reg.clone(),
        Arc::new(AuditLogger::new(None)),
    );
    laptop_cluster.attach_config_path(laptop_cfg_path);
    laptop_reg.attach_cluster(Arc::downgrade(&laptop_cluster));

    let (stop_laptop_tx, stop_laptop_rx) = tokio::sync::oneshot::channel::<()>();
    let laptop_app = build_cluster_only_router(laptop_cluster.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            laptop_listener,
            laptop_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = stop_laptop_rx.await;
        })
        .await;
    });

    // =========================================================================
    // 2. Headless VPS MCP Node (`izhimu` equivalent) — dials OUTBOUND to Laptop
    // =========================================================================
    let vps_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vps_addr = vps_listener.local_addr().unwrap();
    let vps_cfg_path = tmp.path().join("vps.toml");
    let mut vps_cfg = Config::default();
    vps_cfg.server.mcp_http_enabled = true;
    vps_cfg.server.bind = vps_addr.to_string();
    vps_cfg.server.expose_local_workspaces = false;
    vps_cfg.workspaces.clear();
    vps_cfg.security.allowed_roots.clear();
    vps_cfg.cluster.enabled = true;
    vps_cfg.cluster.node_id = "izhimu".to_string();
    vps_cfg.cluster.node_alias = "izhimu".to_string();
    vps_cfg.cluster.management_enabled = false;
    vps_cfg.cluster.accept_workers = true;
    vps_cfg.cluster.lan_discovery = false;
    vps_cfg.save_to_file(&vps_cfg_path).unwrap();

    let vps_reg =
        Arc::new(ToolRegistry::from_config(&vps_cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let (vps_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let vps_cluster = ClusterManager::new(
        &vps_cfg,
        Arc::new(vps_id),
        &[],
        vps_reg.clone(),
        Arc::new(AuditLogger::new(None)),
    );
    vps_cluster.attach_config_path(vps_cfg_path.clone());
    vps_reg.attach_cluster(Arc::downgrade(&vps_cluster));

    let (stop_vps_tx, stop_vps_rx) = tokio::sync::oneshot::channel::<()>();
    let vps_app = build_cluster_only_router(vps_cluster.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            vps_listener,
            vps_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = stop_vps_rx.await;
        })
        .await;
    });

    // =========================================================================
    // 3. Work Server (`223-bot` equivalent, behind NAT: 0 inbound listeners!)
    //    — ALSO dials OUTBOUND ONLY to Laptop!
    // =========================================================================
    let wk_cfg_path = tmp.path().join("worker.toml");
    let mut wk_cfg = Config {
        workspaces: vec![WorkspaceProfile {
            id: "bot-work-2".to_string(),
            alias: "bot-work".to_string(),
            path: worker_ws.clone(),
            mode: SecurityMode::Full,
            require_git_repo_for_write: false,
        }],
        ..Config::default()
    };
    wk_cfg.server.set_all_mcp_enabled(false);
    wk_cfg.cluster.enabled = true;
    wk_cfg.cluster.node_id = "223-bot".to_string();
    wk_cfg.cluster.node_alias = "223-bot".to_string();
    wk_cfg.cluster.management_enabled = false;
    wk_cfg.cluster.accept_workers = false;
    wk_cfg.cluster.lan_discovery = false;
    wk_cfg.save_to_file(&wk_cfg_path).unwrap();

    let wk_reg =
        Arc::new(ToolRegistry::from_config(&wk_cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let (wk_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let wk_pubkey_b64 = wk_id.pubkey_b64().to_string();
    let wk_cluster = ClusterManager::new(
        &wk_cfg,
        Arc::new(wk_id),
        &[],
        wk_reg.clone(),
        Arc::new(AuditLogger::new(None)),
    );
    wk_cluster.attach_config_path(wk_cfg_path.clone());
    wk_reg.attach_cluster(Arc::downgrade(&wk_cluster));

    // Pair VPS -> Laptop and Worker -> Laptop (star topology into Laptop; zero direct pairing!)
    let invite_for_vps = laptop_cluster
        .mint_enrollment_ticket_with_options(300, None, Some(SecurityMode::Full), false)
        .unwrap();
    let invite_for_wk = laptop_cluster
        .mint_enrollment_ticket_with_options(300, None, Some(SecurityMode::Full), false)
        .unwrap();

    vps_cluster
        .add_upstream_from_ticket(&invite_for_vps.join_uri, Some("haoran-ubuntu"), Vec::new())
        .unwrap();
    wk_cluster
        .add_upstream_from_ticket(&invite_for_wk.join_uri, Some("haoran-ubuntu"), Vec::new())
        .unwrap();

    // Wait for Mesh PEX auto-trust & direct P2P `223-bot -> izhimu` tunnel establishment!
    for _ in 0..120 {
        let vps_has_direct_wk = vps_cluster
            .workers_snapshot()
            .iter()
            .any(|w| w.node_id == "223-bot" && w.online);
        let wk_has_auto_vps = wk_cluster
            .export_upstreams()
            .iter()
            .any(|u| u.auto_mesh && u.alias == "izhimu");
        if vps_has_direct_wk && wk_has_auto_vps {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    assert!(
        vps_cluster
            .workers_snapshot()
            .iter()
            .any(|w| w.node_id == "223-bot" && w.online),
        "VPS must auto-trust and accept direct P2P tunnel from Work Server via Mesh PEX"
    );
    assert!(
        wk_cluster.persist_live_cluster_routing(),
        "Work Server must persist auto-discovered VPS upstream route to waldo.toml"
    );
    let persisted_wk_cfg = Config::load_from_file(&wk_cfg_path).unwrap();
    assert!(
        persisted_wk_cfg
            .cluster
            .upstreams
            .iter()
            .any(|u| u.auto_mesh && u.alias == "izhimu"),
        "Auto-discovered P2P upstream must be saved on disk in waldo.toml"
    );

    // =========================================================================
    // 4. SHUT DOWN LAPTOP COMPLETELY! Verify VPS <-> Work Server stays online!
    // =========================================================================
    laptop_cluster.stop_background_tasks();
    let _ = stop_laptop_tx.send(());

    // Wait for Laptop tunnel to drop on VPS while verifying `223-bot` remains online
    for _ in 0..80 {
        let snap = vps_cluster.snapshot();
        let laptop_offline = snap
            .peers
            .iter()
            .find(|p| p.node_id == "haoran-ubuntu")
            .is_some_and(|p| !p.online);
        if laptop_offline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Verify `list_nodes` on VPS still shows `223-bot` ONLINE after Laptop shutdown!
    let nodes_out = vps_reg.call("list_nodes", json!({})).await.unwrap();
    let nodes_json: Value = serde_json::from_str(first_text(&nodes_out)).unwrap();
    let bot_node = nodes_json["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["nodeId"].as_str() == Some("223-bot"))
        .expect("223-bot must remain in list_nodes after Laptop shuts down");
    assert_eq!(bot_node["status"].as_str(), Some("online"));
    assert_eq!(bot_node["authorizedWorkspaces"].as_u64(), Some(1));

    // Verify remote tool execution (`read` and `write`) on `223-bot` through VPS works directly!
    let read_after_shutdown = vps_reg
        .call_detailed_with_context(
            "read",
            json!({
                "node": "223-bot",
                "workspace": "bot-work",
                "path": "server.txt"
            }),
            Some("post-laptop-shutdown"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(read_after_shutdown.audit_status, "ok");
    assert!(
        first_text(&read_after_shutdown.output).contains("from-work-server-alive"),
        "Direct tool execution between VPS and Work Server must succeed while Laptop is off"
    );

    let write_after_shutdown = vps_reg
        .call_detailed_with_context(
            "write",
            json!({
                "node": "223-bot",
                "workspace": "bot-work",
                "path": "p2p-survived.txt",
                "content": "mesh-alive-without-laptop"
            }),
            Some("post-laptop-shutdown"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(write_after_shutdown.audit_status, "ok");
    assert_eq!(
        std::fs::read_to_string(worker_ws.join("p2p-survived.txt")).unwrap(),
        "mesh-alive-without-laptop"
    );

    // =========================================================================
    // 5. Verify revocation tombstone blocks stale PEX resurrection
    // =========================================================================
    assert!(vps_cluster.revoke_worker("223-bot"));
    assert!(
        vps_cluster
            .export_revoked_peer_pubkeys()
            .contains(&wk_pubkey_b64)
    );

    wk_cluster.stop_background_tasks();
    vps_cluster.stop_background_tasks();
    let _ = stop_vps_tx.send(());
}

#[tokio::test]
async fn test_symmetric_dialable_triangle_mesh_dedup_and_mesh_wide_revoke() {
    use std::net::SocketAddr;
    use std::time::Duration;
    use waldo::cluster::ClusterManager;
    use waldo::cluster::crypto::NodeIdentity;
    use waldo::config::{Config, WorkspaceProfile};
    use waldo::mcp::http::build_cluster_only_router;

    let tmp = tempfile::TempDir::new().unwrap();
    let ws_a = tmp.path().join("ws-a");
    let ws_b = tmp.path().join("ws-b");
    let ws_c = tmp.path().join("ws-c");
    std::fs::create_dir_all(&ws_a).unwrap();
    std::fs::create_dir_all(&ws_b).unwrap();
    std::fs::create_dir_all(&ws_c).unwrap();
    std::fs::write(ws_c.join("c.txt"), "symmetric-c-ok").unwrap();

    let spawn_node = |node_id: &'static str, ws_path: std::path::PathBuf| async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut cfg = Config {
            workspaces: vec![WorkspaceProfile {
                id: format!("{node_id}-ws"),
                alias: format!("{node_id}-ws"),
                path: ws_path,
                mode: SecurityMode::WorkspaceWrite,
                require_git_repo_for_write: false,
            }],
            ..Config::default()
        };
        cfg.server.set_all_mcp_enabled(false);
        cfg.server.bind = addr.to_string();
        cfg.cluster.enabled = true;
        cfg.cluster.node_id = node_id.to_string();
        cfg.cluster.node_alias = node_id.to_string();
        cfg.cluster.management_enabled = true;
        cfg.cluster.accept_workers = true;
        cfg.cluster.lan_discovery = false;

        let reg =
            Arc::new(ToolRegistry::from_config(&cfg, Arc::new(FileMutationQueue::new())).unwrap());
        let (id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
        let pub_b64 = id.pubkey_b64().to_string();
        let cluster = ClusterManager::new(
            &cfg,
            Arc::new(id),
            &[],
            reg.clone(),
            Arc::new(AuditLogger::new(None)),
        );
        reg.attach_cluster(Arc::downgrade(&cluster));
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let app = build_cluster_only_router(cluster.clone());
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = stop_rx.await;
            })
            .await;
        });
        (cluster, reg, pub_b64, stop_tx)
    };

    let (cluster_a, _reg_a, _pk_a, stop_a) = spawn_node("node-a", ws_a).await;
    let (cluster_b, reg_b, _pk_b, stop_b) = spawn_node("node-b", ws_b).await;
    let (cluster_c, _reg_c, pk_c, stop_c) = spawn_node("node-c", ws_c).await;

    let inv_b = cluster_a
        .mint_enrollment_ticket_with_options(300, None, Some(SecurityMode::WorkspaceWrite), true)
        .unwrap();
    let inv_c = cluster_a
        .mint_enrollment_ticket_with_options(300, None, Some(SecurityMode::WorkspaceWrite), true)
        .unwrap();

    cluster_b
        .add_upstream_from_ticket(&inv_b.join_uri, Some("node-a"), Vec::new())
        .unwrap();
    cluster_c
        .add_upstream_from_ticket(&inv_c.join_uri, Some("node-a"), Vec::new())
        .unwrap();

    // Wait for B <-> C direct P2P link (`!is_relayed`)
    for _ in 0..120 {
        let b_direct_c = cluster_b
            .snapshot()
            .peers
            .iter()
            .any(|p| p.node_id == "node-c" && p.online && !p.is_relayed);
        let c_direct_b = cluster_c
            .snapshot()
            .peers
            .iter()
            .any(|p| p.node_id == "node-b" && p.online && !p.is_relayed);
        if b_direct_c && c_direct_b {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    assert!(
        cluster_b
            .snapshot()
            .peers
            .iter()
            .any(|p| p.node_id == "node-c" && p.online && !p.is_relayed),
        "Dialable symmetric nodes B and C must establish a direct non-relayed tunnel"
    );

    // Revoking `node-c` on `node-a` floods signed `SyncMeshPeerRevoke` so `node-b` ALSO evicts & tombstones `node-c`!
    assert!(cluster_a.revoke_worker("node-c"));
    for _ in 0..80 {
        if cluster_b.export_revoked_peer_pubkeys().contains(&pk_c) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        cluster_b.export_revoked_peer_pubkeys().contains(&pk_c),
        "Mesh-wide peer revocation must propagate tombstones to surviving peers"
    );
    assert!(
        !cluster_b
            .snapshot()
            .peers
            .iter()
            .any(|p| p.node_id == "node-c")
    );

    // Shut down A and verify B remains clean and operational
    cluster_a.stop_background_tasks();
    let _ = stop_a.send(());
    let _ = reg_b;

    cluster_b.stop_background_tasks();
    cluster_c.stop_background_tasks();
    let _ = stop_b.send(());
    let _ = stop_c.send(());
}

#[tokio::test]
async fn test_remote_admin_fetch_audit_logs_outbound_hub_version_and_update_node_preflight() {
    use std::net::SocketAddr;
    use std::time::Duration;
    use waldo::cluster::ClusterManager;
    use waldo::cluster::crypto::NodeIdentity;
    use waldo::cluster::protocol::RemoteAdminAction;
    use waldo::config::{Config, WorkspaceProfile};
    use waldo::mcp::http::build_cluster_only_router;

    let tmp = tempfile::TempDir::new().unwrap();
    let hub_ws = tmp.path().join("hub-ws");
    let wk_ws = tmp.path().join("wk-ws");
    std::fs::create_dir_all(&hub_ws).unwrap();
    std::fs::create_dir_all(&wk_ws).unwrap();

    let hub_audit_path = tmp.path().join("hub-audit.jsonl");
    let wk_audit_path = tmp.path().join("wk-audit.jsonl");
    let hub_audit = Arc::new(AuditLogger::new(Some(hub_audit_path)));
    let wk_audit = Arc::new(AuditLogger::new(Some(wk_audit_path)));

    hub_audit
        .record_compacted_with_node(
            Some("sess-hub-1"),
            Some("gemini"),
            Some("local"),
            None,
            "read",
            json!({ "workspace": "HubWS", "path": "README.md" }),
            "ok",
            9,
            None,
        )
        .await;
    wk_audit
        .record_compacted_with_node(
            Some("sess-wk-1"),
            Some("claude"),
            None,
            None,
            "bash",
            json!({ "workspace": "WorkerWS", "command": "git status" }),
            "denied",
            0,
            Some("Read-only guard"),
        )
        .await;

    let hub_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = hub_listener.local_addr().unwrap();
    let mut hub_cfg = Config {
        workspaces: vec![WorkspaceProfile {
            id: "hub-ws".to_string(),
            alias: "HubWS".to_string(),
            path: hub_ws,
            mode: SecurityMode::WorkspaceWrite,
            require_git_repo_for_write: false,
        }],
        ..Config::default()
    };
    hub_cfg.ensure_workspaces_populated();
    hub_cfg.cluster.node_id = "vps-hub".to_string();
    hub_cfg.cluster.node_alias = "VPS-Gateway".to_string();
    hub_cfg.cluster.management_enabled = true;
    hub_cfg.cluster.lan_discovery = false;
    hub_cfg.cluster.cluster_bind = Some(hub_addr.to_string());

    let hub_reg =
        Arc::new(ToolRegistry::from_config(&hub_cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let (hub_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let hub_cluster = ClusterManager::new(
        &hub_cfg,
        Arc::new(hub_id),
        &[],
        hub_reg.clone(),
        hub_audit.clone(),
    );
    hub_reg.attach_cluster(Arc::downgrade(&hub_cluster));

    let invite = hub_cluster
        .mint_enrollment_ticket_with_options(300, None, Some(SecurityMode::Full), true)
        .unwrap();

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let hub_app = build_cluster_only_router(hub_cluster.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            hub_listener,
            hub_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = stop_rx.await;
        })
        .await;
    });

    let mut wk_cfg = Config {
        workspaces: vec![WorkspaceProfile {
            id: "wk-ws".to_string(),
            alias: "WorkerWS".to_string(),
            path: wk_ws,
            mode: SecurityMode::WorkspaceWrite,
            require_git_repo_for_write: false,
        }],
        ..Config::default()
    };
    wk_cfg.ensure_workspaces_populated();
    wk_cfg.cluster.node_id = "223-bot".to_string();
    wk_cfg.cluster.node_alias = "223-bot".to_string();
    wk_cfg.cluster.management_enabled = true;
    wk_cfg.cluster.lan_discovery = false;

    let wk_reg =
        Arc::new(ToolRegistry::from_config(&wk_cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let (wk_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let wk_cluster = ClusterManager::new(
        &wk_cfg,
        Arc::new(wk_id),
        &[],
        wk_reg.clone(),
        wk_audit.clone(),
    );
    wk_reg.attach_cluster(Arc::downgrade(&wk_cluster));
    wk_cluster
        .add_upstream_from_ticket(&invite.join_uri, Some("VPS-Gateway"), Vec::new())
        .unwrap();

    for _ in 0..80 {
        let hub_has_peer = hub_cluster
            .snapshot()
            .peers
            .iter()
            .any(|p| p.online && p.admin_route_id.is_some());
        let wk_has_peer = wk_cluster.snapshot().peers.iter().any(|p| {
            p.online && p.admin_route_id.is_some() && p.version == env!("CARGO_PKG_VERSION")
        });
        if hub_has_peer && wk_has_peer {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 1. Outbound Worker must learn Hub's exact `version`, `os`, and `arch` from `ManagementStateSync`
    let wk_snap = wk_cluster.snapshot();
    let hub_peer = wk_snap
        .peers
        .iter()
        .find(|p| p.node_id == "vps-hub")
        .expect("vps-hub in worker peer mesh");
    assert_eq!(hub_peer.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(hub_peer.os, std::env::consts::OS);
    assert_eq!(hub_peer.arch, std::env::consts::ARCH);
    let mcp_hub_worker = wk_cluster
        .mcp_workers_snapshot()
        .into_iter()
        .find(|w| w.node_id == "vps-hub")
        .expect("vps-hub in mcp_workers_snapshot");
    assert_eq!(mcp_hub_worker.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(mcp_hub_worker.os, std::env::consts::OS);
    assert_eq!(mcp_hub_worker.arch, std::env::consts::ARCH);

    // 2. Cross-node `fetch_all_peers_audit_logs` works in both directions and tags remote `node_id`
    let (pulled_from_worker, legacy_on_hub) = hub_cluster.fetch_all_peers_audit_logs(50).await;
    assert!(legacy_on_hub.is_empty());
    assert_eq!(pulled_from_worker.len(), 1);
    assert_eq!(pulled_from_worker[0].tool, "bash");
    assert_eq!(pulled_from_worker[0].node_id.as_deref(), Some("223-bot"));

    let (pulled_from_hub, legacy_on_wk) = wk_cluster.fetch_all_peers_audit_logs(50).await;
    assert!(legacy_on_wk.is_empty());
    assert_eq!(pulled_from_hub.len(), 1);
    assert_eq!(pulled_from_hub[0].tool, "read");
    assert_eq!(pulled_from_hub[0].node_id.as_deref(), Some("vps-hub"));

    // 3. `RemoteAdminAction::UpdateNode` executes asynchronously over E2EE tunnel and cleanly rejects
    // local Cargo test source builds without dropping or stalling the tunnel
    let update_err = hub_cluster
        .send_remote_admin_action(
            "223-bot",
            RemoteAdminAction::UpdateNode {
                expected_version: None,
            },
        )
        .await
        .expect_err("source build test binary should decline automatic remote upgrade");
    assert!(
        update_err
            .to_string()
            .contains("Remote self-update is not available on this node"),
        "unexpected UpdateNode message: {update_err}"
    );

    // Tunnel remains healthy right after rejected UpdateNode pre-flight
    let (pulled_again, _) = hub_cluster.fetch_all_peers_audit_logs(50).await;
    assert_eq!(pulled_again.len(), 1);

    wk_cluster.stop_background_tasks();
    hub_cluster.stop_background_tasks();
    let _ = stop_tx.send(());
}

#[tokio::test]
async fn task_tracking_multi_agent_subtasks_isolation_readonly_clamp_and_audit() {
    use waldo::audit::load_recent_audit_entries;
    use waldo::config::{Config, TaskTrackingMode, WorkspaceProfile};

    let tmp_alpha = TempDir::new().unwrap();
    let tmp_beta = TempDir::new().unwrap();
    let tmp_audit = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp_alpha.path().join(".git")).unwrap();
    std::fs::create_dir_all(tmp_beta.path().join(".git")).unwrap();
    std::fs::write(tmp_alpha.path().join("alpha.txt"), "alpha-v1\n").unwrap();
    std::fs::write(tmp_beta.path().join("beta.txt"), "beta-v1\n").unwrap();

    let audit_path = tmp_audit.path().join("task-audit.jsonl");
    let mut cfg = Config::default();
    cfg.tools.task_tracking = TaskTrackingMode::Optional;
    cfg.tools.recommend_multi_agent = true;
    cfg.workspaces = vec![
        WorkspaceProfile {
            id: "alpha".to_string(),
            alias: "Alpha".to_string(),
            path: tmp_alpha.path().to_path_buf(),
            mode: SecurityMode::Full,
            require_git_repo_for_write: true,
        },
        WorkspaceProfile {
            id: "beta".to_string(),
            alias: "Beta".to_string(),
            path: tmp_beta.path().to_path_buf(),
            mode: SecurityMode::Full,
            require_git_repo_for_write: true,
        },
    ];

    let reg = Arc::new(
        ToolRegistry::from_config(&cfg, Arc::new(FileMutationQueue::new())).expect("registry"),
    );
    let audit = Arc::new(AuditLogger::new(Some(audit_path.clone())));
    let dispatcher = McpDispatcher::new(reg.clone(), audit);

    // 1. `initialize` includes both Task Tracking and Multi-Agent Delegation instructions
    let init_resp = dispatcher
        .handle_request_with_client(
            serde_json::from_str(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
                .unwrap(),
            None,
            Some("gemini-host"),
        )
        .await
        .unwrap();
    let init_val = serde_json::to_value(&init_resp).unwrap();
    let instructions = init_val["result"]["instructions"].as_str().unwrap();
    assert!(instructions.contains("Task Tracking:"));
    assert!(instructions.contains("Multi-Agent Delegation:"));

    // 2. `list_workspaces` includes JIT `multiAgentGuidance`
    let lw_resp = dispatcher
        .handle_request_with_client(
            serde_json::from_str(
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_workspaces","arguments":{}}}"#,
            )
            .unwrap(),
            None,
            Some("gemini-host"),
        )
        .await
        .unwrap();
    let lw_val = serde_json::to_value(&lw_resp).unwrap();
    let lw_payload: Value =
        serde_json::from_str(lw_val["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(lw_payload["multiAgentGuidance"].as_str().is_some());

    // 3. Lead agent batch-registers a parent task + 2 parallel subagent tasks across Alpha & Beta
    //    (Subagent A is writable on Alpha; Subagent B is clamped to `read_only: true` on Beta)
    let start_resp = dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "start_task",
                    "arguments": {
                        "title": "Cross-repo refactor & audit",
                        "workspace": "Alpha",
                        "subtasks": [
                            { "title": "Update Alpha config", "workspace": "Alpha", "read_only": false },
                            { "title": "Inspect Beta usage", "workspace": "Beta", "read_only": true }
                        ]
                    }
                }
            }))
            .unwrap(),
            None, // Stateless cloud MCP proxy omitting Mcp-Session-Id!
            Some("gemini-host"),
        )
        .await
        .unwrap();
    let start_val = serde_json::to_value(&start_resp).unwrap();
    let start_payload: Value =
        serde_json::from_str(start_val["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let parent_id = start_payload["taskId"].as_str().unwrap().to_string();
    let sub_a_id = start_payload["subtasks"][0]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    let sub_b_id = start_payload["subtasks"][1]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        start_payload["subtasks"][1]["effectiveMode"].as_str(),
        Some("read-only")
    );

    // 4. Stateless concurrent subagent calls without `node`/`workspace` or `Mcp-Session-Id` route
    //    strictly by `task_id` without clobbering each other's shared `client_id`!
    let sub_a_write = dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "write",
                    "arguments": {
                        "task_id": sub_a_id,
                        "path": "alpha.txt",
                        "content": "alpha-v2\n"
                    }
                }
            }))
            .unwrap(),
            None,
            Some("gemini-host"),
        )
        .await
        .unwrap();
    let sub_a_write_val = serde_json::to_value(&sub_a_write).unwrap();
    assert!(sub_a_write_val["result"]["isError"].is_null());
    assert_eq!(
        std::fs::read_to_string(tmp_alpha.path().join("alpha.txt")).unwrap(),
        "alpha-v2\n"
    );

    // Subagent B reads Beta via `task_id` alone
    let sub_b_read = dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "read",
                    "arguments": {
                        "task_id": sub_b_id,
                        "path": "beta.txt"
                    }
                }
            }))
            .unwrap(),
            None,
            Some("gemini-host"),
        )
        .await
        .unwrap();
    let sub_b_read_val = serde_json::to_value(&sub_b_read).unwrap();
    assert!(
        sub_b_read_val["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("beta-v1")
    );

    // Subagent B attempting `write` or `bash` on Full-mode Beta is DENIED by per-task `read_only` clamp!
    let sub_b_write = dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "write",
                    "arguments": {
                        "task_id": sub_b_id,
                        "path": "beta.txt",
                        "content": "unauthorized\n"
                    }
                }
            }))
            .unwrap(),
            None,
            Some("gemini-host"),
        )
        .await
        .unwrap();
    let sub_b_write_val = serde_json::to_value(&sub_b_write).unwrap();
    assert_eq!(sub_b_write_val["result"]["isError"], json!(true));
    assert!(
        sub_b_write_val["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("clamped to 'read-only'")
    );

    // Subagent B attempting to pass `workspace: "Alpha"` while carrying `sub_b_id` (bound to Beta)
    // is blocked by `TASK_WORKSPACE_MISMATCH`!
    let sub_b_drift = dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 60,
                "method": "tools/call",
                "params": {
                    "name": "read",
                    "arguments": {
                        "task_id": sub_b_id,
                        "workspace": "Alpha",
                        "path": "alpha.txt"
                    }
                }
            }))
            .unwrap(),
            None,
            Some("gemini-host"),
        )
        .await
        .unwrap();
    let sub_b_drift_val = serde_json::to_value(&sub_b_drift).unwrap();
    assert_eq!(sub_b_drift_val["result"]["isError"], json!(true));
    assert!(
        sub_b_drift_val["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("TASK_WORKSPACE_MISMATCH")
    );

    // 5. Another sibling task (even from a second authenticated CLI client `codex-cli`) starting on Alpha
    //    sees Subagent A and its `recentTouchedFiles` (`alpha.txt`), yet cannot hijack `sub_a_id`!
    let hijack_attempt = dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 61,
                "method": "tools/call",
                "params": {
                    "name": "read",
                    "arguments": {
                        "task_id": sub_a_id,
                        "path": "alpha.txt"
                    }
                }
            }))
            .unwrap(),
            None,
            Some("codex-cli"),
        )
        .await
        .unwrap();
    assert!(
        serde_json::to_value(&hijack_attempt).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("TASK_CLIENT_MISMATCH")
    );

    // Anonymous (`client_id: None`) caller also cannot hijack an authenticated client's `task_id`
    let anon_hijack_attempt = dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 62,
                "method": "tools/call",
                "params": {
                    "name": "read",
                    "arguments": {
                        "task_id": sub_a_id,
                        "path": "alpha.txt"
                    }
                }
            }))
            .unwrap(),
            None,
            None,
        )
        .await
        .unwrap();
    assert!(
        serde_json::to_value(&anon_hijack_attempt).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("TASK_CLIENT_MISMATCH")
    );

    let peer_start = dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "start_task",
                    "arguments": {
                        "title": "Parallel terminal check on Alpha",
                        "workspace": "Alpha"
                    }
                }
            }))
            .unwrap(),
            None,
            Some("codex-cli"),
        )
        .await
        .unwrap();
    let peer_payload: Value = serde_json::from_str(
        serde_json::to_value(&peer_start).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let active_peers = peer_payload["activePeerTasks"].as_array().unwrap();
    assert!(active_peers.iter().any(|p| {
        p["taskId"].as_str() == Some(sub_a_id.as_str())
            && p["recentTouchedFiles"]
                .as_array()
                .is_some_and(|files| files.contains(&json!("alpha.txt")))
    }));

    // 6. Nested grandchild subtask under `sub_a_id` (`parent_id -> sub_a_id -> grandchild_id`)
    //    is ALSO closed transitively when `finish_task` runs with `cascade: true` on `parent_id`!
    let gc_resp = dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 79,
                "method": "tools/call",
                "params": {
                    "name": "start_task",
                    "arguments": {
                        "title": "Grandchild nested verification",
                        "parent_task_id": sub_a_id,
                        "read_only": true
                    }
                }
            }))
            .unwrap(),
            None,
            Some("gemini-host"),
        )
        .await
        .unwrap();
    let gc_payload: Value = serde_json::from_str(
        serde_json::to_value(&gc_resp).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let grandchild_id = gc_payload["taskId"].as_str().unwrap().to_string();
    assert_eq!(gc_payload["qualifiedId"], json!("local/alpha"));

    let finish_resp = dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "finish_task",
                    "arguments": {
                        "task_id": parent_id,
                        "status": "completed",
                        "summary": "Alpha updated and Beta verified",
                        "cascade": true
                    }
                }
            }))
            .unwrap(),
            None,
            Some("gemini-host"),
        )
        .await
        .unwrap();
    let finish_payload: Value = serde_json::from_str(
        serde_json::to_value(&finish_resp).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(finish_payload["status"], json!("completed"));
    let cascaded_ids = finish_payload["cascadedSubtaskIds"].as_array().unwrap();
    assert_eq!(cascaded_ids.len(), 3);
    assert!(cascaded_ids.contains(&json!(grandchild_id)));

    // Subsequent call with closed `sub_a_id` fails closed with `TASK_INACTIVE`
    let after_close = dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "read",
                    "arguments": {
                        "task_id": sub_a_id,
                        "path": "alpha.txt"
                    }
                }
            }))
            .unwrap(),
            None,
            Some("gemini-host"),
        )
        .await
        .unwrap();
    let after_close_val = serde_json::to_value(&after_close).unwrap();
    assert_eq!(after_close_val["result"]["isError"], json!(true));
    assert!(
        after_close_val["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("TASK_INACTIVE")
    );

    // 7. Audit JSONL entries persist `task_id`, `parent_task_id`, `task_title`, and `spawned_subtasks`
    let entries = load_recent_audit_entries(&audit_path, 25);
    let write_audit = entries
        .iter()
        .find(|e| e.tool == "write" && e.status == "ok")
        .expect("write audit record");
    assert_eq!(write_audit.task_id.as_deref(), Some(sub_a_id.as_str()));
    assert_eq!(
        write_audit.parent_task_id.as_deref(),
        Some(parent_id.as_str())
    );
    assert_eq!(
        write_audit.task_title.as_deref(),
        Some("Update Alpha config")
    );
    let root_start_audit = entries
        .iter()
        .find(|e| e.tool == "start_task" && e.task_id.as_deref() == Some(parent_id.as_str()))
        .expect("root start_task audit record");
    assert_eq!(
        root_start_audit.arguments["spawned_subtasks"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn task_tracking_modes_off_mutations_required_and_prompt_switches_hot_reload() {
    use waldo::config::{Config, TaskTrackingMode, WorkspaceProfile};

    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join(".git")).unwrap();
    std::fs::write(tmp.path().join("hello.txt"), "hi\n").unwrap();

    let mut cfg = Config::default();
    cfg.tools.task_tracking = TaskTrackingMode::Off;
    cfg.tools.recommend_multi_agent = false;
    cfg.workspaces = vec![WorkspaceProfile {
        id: "demo".to_string(),
        alias: "Demo".to_string(),
        path: tmp.path().to_path_buf(),
        mode: SecurityMode::Full,
        require_git_repo_for_write: true,
    }];

    let reg =
        Arc::new(ToolRegistry::from_config(&cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let dispatcher = McpDispatcher::new(reg.clone(), Arc::new(AuditLogger::new(None)));

    // 1. Mode `Off`: `start_task` / `finish_task` hidden, `read` schema has no `task_id`, instructions omit task/multi-agent clauses
    let names_off = dispatcher.tool_names();
    assert!(!names_off.contains(&"start_task".to_string()));
    assert!(!names_off.contains(&"finish_task".to_string()));
    assert!(!reg.mcp_instructions().contains("Task Tracking"));
    assert!(!reg.mcp_instructions().contains("Multi-Agent Delegation"));
    let read_desc_off = reg
        .list()
        .iter()
        .find(|d| d.name == "read")
        .cloned()
        .unwrap();
    assert!(
        read_desc_off.input_schema["properties"]
            .get("task_id")
            .is_none()
    );

    // 2. Hot-reload to `Mutations` with `recommend_multi_agent = false`:
    //    `read` succeeds without `task_id`, `write` without `task_id` returns `TASK_REGISTRATION_REQUIRED`!
    cfg.tools.task_tracking = TaskTrackingMode::Mutations;
    cfg.tools.recommend_multi_agent = false;
    reg.reload_from_config(&cfg).unwrap();

    assert!(dispatcher.tool_names().contains(&"start_task".to_string()));
    assert!(
        reg.mcp_instructions()
            .contains("Task Tracking (Required for Mutations)")
    );
    assert!(!reg.mcp_instructions().contains("Multi-Agent Delegation"));

    let read_ok = reg
        .call("read", json!({ "path": "hello.txt" }))
        .await
        .unwrap();
    assert!(read_ok.is_error.is_none());

    let write_blocked = reg
        .call("write", json!({ "path": "hello.txt", "content": "v2\n" }))
        .await
        .unwrap();
    assert_eq!(write_blocked.is_error, Some(true));
    assert!(first_text(&write_blocked).contains("TASK_REGISTRATION_REQUIRED"));

    // 3. Hot-reload to `Required`: even `read` without `task_id` returns `TASK_REGISTRATION_REQUIRED`,
    //    and succeeds immediately once `start_task` issues an active `task_id`!
    cfg.tools.task_tracking = TaskTrackingMode::Required;
    reg.reload_from_config(&cfg).unwrap();

    let read_blocked = reg
        .call("read", json!({ "path": "hello.txt" }))
        .await
        .unwrap();
    assert_eq!(read_blocked.is_error, Some(true));
    assert!(first_text(&read_blocked).contains("TASK_REGISTRATION_REQUIRED"));

    let started = reg
        .call(
            "start_task",
            json!({ "title": "Read file under strict gate" }),
        )
        .await
        .unwrap();
    let started_json: Value = serde_json::from_str(first_text(&started)).unwrap();
    let tid = started_json["taskId"].as_str().unwrap();

    let read_with_tid = reg
        .call("read", json!({ "path": "hello.txt", "task_id": tid }))
        .await
        .unwrap();
    assert!(read_with_tid.is_error.is_none());
    assert!(first_text(&read_with_tid).contains("hi"));
}

#[tokio::test]
async fn cross_node_realtime_task_lifecycle_sync_over_management_state_sync() {
    use std::net::SocketAddr;
    use std::time::Duration;
    use waldo::cluster::ClusterManager;
    use waldo::cluster::crypto::NodeIdentity;
    use waldo::config::{Config, WorkspaceProfile};
    use waldo::mcp::http::build_cluster_only_router;
    use waldo::tools::tasks::TaskStatus;

    let tmp = TempDir::new().unwrap();
    let hub_ws = tmp.path().join("hub_ws");
    let mgr_ws = tmp.path().join("mgr_ws");
    std::fs::create_dir_all(hub_ws.join(".git")).unwrap();
    std::fs::create_dir_all(mgr_ws.join(".git")).unwrap();
    std::fs::write(hub_ws.join("lib.rs"), "pub fn run() {}\n").unwrap();

    let hub_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = hub_listener.local_addr().unwrap();

    let mut hub_cfg = Config {
        workspaces: vec![WorkspaceProfile {
            id: "hub-code".to_string(),
            alias: "HubCode".to_string(),
            path: hub_ws,
            mode: SecurityMode::WorkspaceWrite,
            require_git_repo_for_write: false,
        }],
        ..Config::default()
    };
    hub_cfg.ensure_workspaces_populated();
    hub_cfg.cluster.node_id = "vps-hub".to_string();
    hub_cfg.cluster.node_alias = "VPS-Gateway".to_string();
    hub_cfg.cluster.management_enabled = true;
    hub_cfg.cluster.lan_discovery = false;
    hub_cfg.cluster.cluster_bind = Some(hub_addr.to_string());

    let hub_reg =
        Arc::new(ToolRegistry::from_config(&hub_cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let hub_audit = Arc::new(AuditLogger::new(None));
    let (hub_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let hub_cluster = ClusterManager::new(
        &hub_cfg,
        Arc::new(hub_id),
        &[],
        hub_reg.clone(),
        hub_audit.clone(),
    );
    hub_reg.attach_cluster(Arc::downgrade(&hub_cluster));
    let hub_dispatcher = McpDispatcher::new(hub_reg.clone(), hub_audit);

    let invite = hub_cluster
        .mint_enrollment_ticket_with_options(300, None, Some(SecurityMode::Full), true)
        .unwrap();

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let hub_app = build_cluster_only_router(hub_cluster.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            hub_listener,
            hub_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = stop_rx.await;
        })
        .await;
    });

    let mut mgr_cfg = Config {
        workspaces: vec![WorkspaceProfile {
            id: "mgr-code".to_string(),
            alias: "MgrCode".to_string(),
            path: mgr_ws,
            mode: SecurityMode::WorkspaceWrite,
            require_git_repo_for_write: false,
        }],
        ..Config::default()
    };
    mgr_cfg.ensure_workspaces_populated();
    mgr_cfg.cluster.node_id = "desktop-mgr".to_string();
    mgr_cfg.cluster.node_alias = "Desktop-Manager".to_string();
    mgr_cfg.cluster.management_enabled = true;
    mgr_cfg.cluster.lan_discovery = false;

    let mgr_reg =
        Arc::new(ToolRegistry::from_config(&mgr_cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let (mgr_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let mgr_cluster = ClusterManager::new(
        &mgr_cfg,
        Arc::new(mgr_id),
        &[],
        mgr_reg.clone(),
        Arc::new(AuditLogger::new(None)),
    );
    mgr_reg.attach_cluster(Arc::downgrade(&mgr_cluster));
    mgr_cluster
        .add_upstream_from_ticket(&invite.join_uri, Some("VPS-Gateway"), Vec::new())
        .unwrap();

    for _ in 0..80 {
        if mgr_cluster
            .snapshot()
            .peer_hub_snapshots
            .iter()
            .any(|h| h.hub_node_id == "vps-hub")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 1. Agent directly connected to `vps-hub` calls `start_task` with 2 subtasks
    let started_resp = hub_dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "start_task",
                    "arguments": {
                        "title": "Audit VPS pipeline",
                        "node": "local",
                        "workspace": "HubCode",
                        "subtasks": [
                            { "title": "Inspect read paths", "read_only": true },
                            { "title": "Patch handler" }
                        ]
                    }
                }
            }))
            .unwrap(),
            Some("sess-vps"),
            Some("claude-code"),
        )
        .await
        .unwrap();
    let started_val = serde_json::to_value(&started_resp).unwrap();
    assert!(started_val["result"]["isError"].is_null());
    let payload: Value = serde_json::from_str(
        started_val["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let parent_id = payload["taskId"].as_str().unwrap().to_string();
    let sub_ro_id = payload["subtasks"][0]["taskId"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. `desktop-mgr` receives all 3 active tasks in real time via `ManagementStateSync` without polling logs!
    let mut synced_tasks = Vec::new();
    for _ in 0..80 {
        if let Some(hub_snap) = mgr_cluster
            .snapshot()
            .peer_hub_snapshots
            .into_iter()
            .find(|h| h.hub_node_id == "vps-hub")
            && hub_snap.tracked_tasks.len() == 3
        {
            synced_tasks = hub_snap.tracked_tasks;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(synced_tasks.len(), 3);
    assert!(synced_tasks.iter().all(|t| t.status == TaskStatus::Active));
    let ro_dto = synced_tasks
        .iter()
        .find(|t| t.task_id == sub_ro_id)
        .unwrap();
    assert!(ro_dto.read_only);
    assert_eq!(ro_dto.effective_mode, SecurityMode::ReadOnly);
    assert_eq!(ro_dto.target_node_id, "vps-hub");
    assert_eq!(ro_dto.workspace_alias, "HubCode");
    assert_eq!(ro_dto.client_id.as_deref(), Some("claude-code"));

    // 3. Intermediate `read` call does NOT alter the semantic DTO snapshot (zero steady-state wire churn)
    let dto_before_read = hub_reg.sync_tasks_dto_snapshot("vps-hub", "VPS-Gateway");
    let read_resp = hub_dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "read",
                    "arguments": { "path": "lib.rs", "task_id": sub_ro_id }
                }
            }))
            .unwrap(),
            Some("sess-vps"),
            Some("claude-code"),
        )
        .await
        .unwrap();
    assert!(serde_json::to_value(&read_resp).unwrap()["result"]["isError"].is_null());
    let dto_after_read = hub_reg.sync_tasks_dto_snapshot("vps-hub", "VPS-Gateway");
    assert_eq!(dto_before_read, dto_after_read);

    // 4. `finish_task(cascade: true)` on `vps-hub` immediately transitions all 3 tasks to `Completed` on `desktop-mgr`
    let finish_resp = hub_dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "finish_task",
                    "arguments": {
                        "task_id": parent_id,
                        "status": "completed",
                        "summary": "All checks clean",
                        "cascade": true
                    }
                }
            }))
            .unwrap(),
            Some("sess-vps"),
            Some("claude-code"),
        )
        .await
        .unwrap();
    assert!(serde_json::to_value(&finish_resp).unwrap()["result"]["isError"].is_null());

    let mut all_completed_synced = false;
    for _ in 0..80 {
        if let Some(hub_snap) = mgr_cluster
            .snapshot()
            .peer_hub_snapshots
            .into_iter()
            .find(|h| h.hub_node_id == "vps-hub")
            && hub_snap.tracked_tasks.len() == 3
            && hub_snap
                .tracked_tasks
                .iter()
                .all(|t| t.status == TaskStatus::Completed)
        {
            let p_dto = hub_snap
                .tracked_tasks
                .iter()
                .find(|t| t.task_id == parent_id)
                .unwrap();
            assert_eq!(p_dto.summary.as_deref(), Some("All checks clean"));
            all_completed_synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(all_completed_synced);

    // 5. Clearing terminal tasks on `vps-hub` syncs empty list cleanly
    assert_eq!(hub_reg.clear_terminal_tasks(), 3);
    let mut cleared_synced = false;
    for _ in 0..80 {
        if let Some(hub_snap) = mgr_cluster
            .snapshot()
            .peer_hub_snapshots
            .into_iter()
            .find(|h| h.hub_node_id == "vps-hub")
            && hub_snap.tracked_tasks.is_empty()
        {
            cleared_synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(cleared_synced);

    mgr_cluster.stop_background_tasks();
    hub_cluster.stop_background_tasks();
    let _ = stop_tx.send(());
}

#[tokio::test]
async fn subpath_fence_sibling_collision_dirty_probe_and_list_resume_closed_loop() {
    use std::process::Command as StdCommand;
    use waldo::config::{Config, WorkspaceProfile};

    let tmp = TempDir::new().unwrap();
    let preen_dir = tmp.path().join("Preen");
    let waldo_dir = tmp.path().join("Waldo");
    std::fs::create_dir_all(preen_dir.join("src")).unwrap();
    std::fs::create_dir_all(waldo_dir.join("src")).unwrap();

    // Initialize real Git repos inside `Preen/` and `Waldo/` (mimicking `perch-rs` monorepo container)
    for repo in [&preen_dir, &waldo_dir] {
        let init_ok = StdCommand::new("git")
            .arg("-C")
            .arg(repo)
            .arg("init")
            .output()
            .is_ok_and(|o| o.status.success());
        assert!(init_ok, "git init must succeed in test repo");
    }
    std::fs::write(
        preen_dir.join("Cargo.toml"),
        "[package]\nname = \"preen\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(preen_dir.join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(
        waldo_dir.join("Cargo.toml"),
        "[package]\nname = \"waldo\"\nversion = \"0.2.6\"\n",
    )
    .unwrap();

    let cfg = Config {
        workspaces: vec![WorkspaceProfile {
            id: "perch-rs".to_string(),
            alias: "perch-rs".to_string(),
            path: tmp.path().to_path_buf(),
            mode: SecurityMode::Full,
            require_git_repo_for_write: true,
        }],
        ..Config::default()
    };

    let reg =
        Arc::new(ToolRegistry::from_config(&cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let dispatcher = McpDispatcher::new(reg.clone(), Arc::new(AuditLogger::new(None)));
    assert!(dispatcher.tool_names().contains(&"list_tasks".to_string()));

    // 1. Start Task A fenced to `subpath: "Preen"` (with a read-only child subtask)
    let start_a = dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "start_task",
                    "arguments": {
                        "workspace": "perch-rs",
                        "subpath": "Preen",
                        "title": "Upgrade Preen GPUI",
                        "subtasks": [
                            { "title": "Inspect Preen src", "subpath": "src", "read_only": true }
                        ]
                    }
                }
            }))
            .unwrap(),
            Some("sess-1"),
            Some("gemini-cli"),
        )
        .await
        .unwrap();
    let payload_a: Value = serde_json::from_str(
        serde_json::to_value(&start_a).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(payload_a["resumed"], json!(false));
    assert_eq!(payload_a["subpath"], json!("Preen"));
    assert_eq!(payload_a["subtasks"][0]["subpath"], json!("Preen/src"));
    let task_a_id = payload_a["taskId"].as_str().unwrap().to_string();

    // Relative `ls`, `bash`, and `write` are anchored inside `Preen/`
    let ls_out = reg
        .call_detailed_with_context(
            "ls",
            json!({ "task_id": task_a_id }),
            None,
            Some("gemini-cli"),
        )
        .await
        .unwrap()
        .output;
    assert!(first_text(&ls_out).contains("Cargo.toml"));
    assert!(!first_text(&ls_out).contains("Waldo/"));

    let (shell_tool, pwd_cmd) = if cfg!(windows) {
        ("powershell", "(Get-Location).Path")
    } else {
        ("bash", "pwd")
    };
    let pwd_out = reg
        .call_detailed_with_context(
            shell_tool,
            json!({ "task_id": task_a_id, "command": pwd_cmd }),
            None,
            Some("gemini-cli"),
        )
        .await
        .unwrap()
        .output;
    assert!(first_text(&pwd_out).trim().replace('\\', "/").ends_with("/Preen"));

    let write_ok = reg
        .call_detailed_with_context(
            "write",
            json!({
                "task_id": task_a_id,
                "path": "src/waldo_owned.rs",
                "content": "pub const OWNED: bool = true;\n"
            }),
            None,
            Some("gemini-cli"),
        )
        .await
        .unwrap()
        .output;
    assert!(write_ok.is_error.is_none());
    assert!(preen_dir.join("src/waldo_owned.rs").is_file());

    // Sibling read (`../Waldo/Cargo.toml`) is permitted, while sibling write (`../Waldo/...` or abs path) is hard-blocked!
    let read_sibling = reg
        .call_detailed_with_context(
            "read",
            json!({ "task_id": task_a_id, "path": "../Waldo/Cargo.toml" }),
            None,
            Some("gemini-cli"),
        )
        .await
        .unwrap()
        .output;
    assert!(read_sibling.is_error.is_none());
    assert!(first_text(&read_sibling).contains("name = \"waldo\""));

    let write_sibling_rel = reg
        .call_detailed_with_context(
            "write",
            json!({
                "task_id": task_a_id,
                "path": "../Waldo/src/escaped.rs",
                "content": "nope\n"
            }),
            None,
            Some("gemini-cli"),
        )
        .await
        .unwrap();
    assert_eq!(write_sibling_rel.audit_status, "denied");
    assert!(first_text(&write_sibling_rel.output).contains("outside task subpath fence 'Preen/'"));

    let write_sibling_abs = reg
        .call_detailed_with_context(
            "write",
            json!({
                "task_id": task_a_id,
                "path": waldo_dir.join("src/escaped.rs").to_str().unwrap(),
                "content": "nope\n"
            }),
            None,
            Some("gemini-cli"),
        )
        .await
        .unwrap();
    assert_eq!(write_sibling_abs.audit_status, "denied");

    // 2. Start Task B on sibling `subpath: "Waldo"` from another client -> `disjoint-sibling`, `conflict: false`!
    let start_b = dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "start_task",
                    "arguments": {
                        "workspace": "perch-rs",
                        "subpath": "Waldo",
                        "title": "Refactor Waldo tasks"
                    }
                }
            }))
            .unwrap(),
            None,
            Some("codex-cli"),
        )
        .await
        .unwrap();
    let payload_b: Value = serde_json::from_str(
        serde_json::to_value(&start_b).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let peers_for_b = payload_b["activePeerTasks"].as_array().unwrap();
    let peer_a_in_b = peers_for_b
        .iter()
        .find(|p| p["taskId"] == json!(task_a_id))
        .expect("Task A visible in workspace peers");
    assert_eq!(peer_a_in_b["subpath"], json!("Preen"));
    assert_eq!(peer_a_in_b["relation"], json!("disjoint-sibling"));
    assert_eq!(peer_a_in_b["conflict"], json!(false));
    assert_eq!(
        peer_a_in_b["recentTouchedFiles"],
        json!(["Preen/src/waldo_owned.rs"])
    );
    assert_eq!(
        payload_b["peerCollisionSummary"]["conflictingPeers"],
        json!(0)
    );

    // 3. Simulate external host terminal editing `Preen/src/external_terminal.rs` + holding an active
    //    Cargo `.cargo-lock` on `Preen/target/release/.cargo-lock` (while `target/debug/.cargo-lock` sits idle!)
    std::fs::write(
        preen_dir.join("src/external_terminal.rs"),
        "// edited in vim right now\n",
    )
    .unwrap();
    std::fs::create_dir_all(preen_dir.join("target/debug")).unwrap();
    std::fs::create_dir_all(preen_dir.join("target/release")).unwrap();
    let idle_lock_path = preen_dir.join("target/debug/.cargo-lock");
    let active_lock_path = preen_dir.join("target/release/.cargo-lock");
    std::fs::write(&idle_lock_path, "").unwrap();
    let held_lock_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&active_lock_path)
        .unwrap();
    #[cfg(unix)]
    unsafe {
        use std::os::unix::io::AsRawFd;
        assert_eq!(
            libc::flock(held_lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB),
            0
        );
    }

    // Start Task C overlapping `Preen/src`: sees `overlapping-scope-conflict` with Task A (`conflict: true`),
    // `disjoint-sibling` with Task B (`conflict: false`), AND detects `external_terminal.rs` (while excluding
    // `waldo_owned.rs`!) + active `target/release/.cargo-lock` (while ignoring idle `target/debug/.cargo-lock`)!
    let start_c = dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "start_task",
                    "arguments": {
                        "workspace": "perch-rs",
                        "subpath": "Preen/src",
                        "title": "Concurrent edit inside Preen/src"
                    }
                }
            }))
            .unwrap(),
            None,
            Some("claude-code"),
        )
        .await
        .unwrap();
    let payload_c: Value = serde_json::from_str(
        serde_json::to_value(&start_c).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let peers_for_c = payload_c["activePeerTasks"].as_array().unwrap();
    // Write-conflicting peer (Task A) is sorted ahead of non-conflicting sibling (Task B)
    assert_eq!(peers_for_c[0]["taskId"], json!(task_a_id));
    assert_eq!(
        peers_for_c[0]["relation"],
        json!("overlapping-scope-conflict")
    );
    assert_eq!(peers_for_c[0]["conflict"], json!(true));
    let dirty_c = payload_c["recentExternalDirtyFiles"].as_array().unwrap();
    assert!(
        dirty_c
            .iter()
            .any(|f| f["workspacePath"] == json!("Preen/src/external_terminal.rs")),
        "external terminal edit within 3m must be surfaced: {dirty_c:?}"
    );
    assert!(
        !dirty_c
            .iter()
            .any(|f| f["workspacePath"] == json!("Preen/src/waldo_owned.rs")),
        "files in Waldo TaskRegistry recentTouchedFiles must be excluded from recentExternalDirtyFiles"
    );
    #[cfg(unix)]
    {
        let locks_c = payload_c["activeBuildLocks"].as_array().unwrap();
        assert_eq!(
            locks_c.len(),
            1,
            "only actively flock-held .cargo-lock should trigger activeBuildLocks: {locks_c:?}"
        );
        assert!(
            locks_c[0]["path"]
                .as_str()
                .unwrap()
                .contains("target/release/.cargo-lock")
        );
        assert!(payload_c["hostActivityWarning"].as_str().is_some());
    }
    drop(held_lock_file);

    // 4. Context compaction / reconnect recovery: `list_tasks(status="active")` returns ONLY `gemini-cli`'s tasks,
    //    and calling `start_task` with the same `(workspace, subpath, title)` resumes `task_a_id` in-place!
    let list_active = dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "list_tasks",
                    "arguments": { "status": "active" }
                }
            }))
            .unwrap(),
            Some("sess-after-reconnect"),
            Some("gemini-cli"),
        )
        .await
        .unwrap();
    let list_payload: Value = serde_json::from_str(
        serde_json::to_value(&list_active).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(list_payload["activeCount"], json!(2)); // Task A + its 1 child subtask (excludes codex-cli & claude-code)
    assert!(
        list_payload["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["taskId"] == json!(task_a_id) && t["subpath"] == json!("Preen"))
    );

    let resumed_a = dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "start_task",
                    "arguments": {
                        "workspace": "perch-rs",
                        "subpath": "Preen",
                        "title": "upgrade preen gpui"
                    }
                }
            }))
            .unwrap(),
            Some("sess-after-reconnect"),
            Some("gemini-cli"),
        )
        .await
        .unwrap();
    let resumed_payload: Value = serde_json::from_str(
        serde_json::to_value(&resumed_a).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(resumed_payload["resumed"], json!(true));
    assert_eq!(resumed_payload["taskId"], json!(task_a_id));
    assert_eq!(resumed_payload["subtasks"].as_array().unwrap().len(), 1);
    assert!(resumed_payload["callCount"].as_u64().unwrap() >= 3);

    // Finish resumed task with `cascade: true` -> full closed loop (`activeCount` drops to 0)
    let fin_a = dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "finish_task",
                    "arguments": {
                        "task_id": task_a_id,
                        "status": "completed",
                        "summary": "Resumed after compaction and completed cleanly",
                        "cascade": true
                    }
                }
            }))
            .unwrap(),
            Some("sess-after-reconnect"),
            Some("gemini-cli"),
        )
        .await
        .unwrap();
    assert!(serde_json::to_value(&fin_a).unwrap()["result"]["isError"].is_null());

    let list_after_finish = dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "list_tasks",
                    "arguments": { "status": "active" }
                }
            }))
            .unwrap(),
            Some("sess-after-reconnect"),
            Some("gemini-cli"),
        )
        .await
        .unwrap();
    let list_after_payload: Value = serde_json::from_str(
        serde_json::to_value(&list_after_finish).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(list_after_payload["activeCount"], json!(0));
}

#[tokio::test]
async fn remote_worker_tunnel_enforces_subpath_fence_and_probes_external_dirty_files() {
    use std::net::SocketAddr;
    use std::process::Command as StdCommand;
    use std::time::Duration;
    use waldo::cluster::ClusterManager;
    use waldo::cluster::crypto::NodeIdentity;
    use waldo::config::{Config, WorkspaceProfile};
    use waldo::mcp::http::build_cluster_only_router;

    let tmp = TempDir::new().unwrap();
    let hub_ws = tmp.path().join("hub_dummy");
    let worker_ws = tmp.path().join("perch_rs");
    let preen_dir = worker_ws.join("Preen");
    let waldo_dir = worker_ws.join("Waldo");
    std::fs::create_dir_all(hub_ws.join(".git")).unwrap();
    std::fs::create_dir_all(preen_dir.join("src")).unwrap();
    std::fs::create_dir_all(waldo_dir.join("src")).unwrap();
    for repo in [&preen_dir, &waldo_dir] {
        assert!(
            StdCommand::new("git")
                .arg("-C")
                .arg(repo)
                .arg("init")
                .output()
                .is_ok_and(|o| o.status.success())
        );
    }
    std::fs::write(
        preen_dir.join("src/remote_dirty.rs"),
        "// dirty on remote worker\n",
    )
    .unwrap();
    std::fs::write(waldo_dir.join("src/lib.rs"), "// sibling repo\n").unwrap();

    let hub_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = hub_listener.local_addr().unwrap();

    let mut hub_cfg = Config {
        workspaces: vec![WorkspaceProfile {
            id: "hub-dummy".to_string(),
            alias: "hub-dummy".to_string(),
            path: hub_ws,
            mode: SecurityMode::ReadOnly,
            require_git_repo_for_write: false,
        }],
        ..Config::default()
    };
    hub_cfg.server.expose_local_workspaces = false;
    hub_cfg.cluster.node_id = "cloud-hub".to_string();
    hub_cfg.cluster.node_alias = "cloud-hub".to_string();
    hub_cfg.cluster.cluster_bind = Some(hub_addr.to_string());
    hub_cfg.cluster.lan_discovery = false;

    let hub_reg =
        Arc::new(ToolRegistry::from_config(&hub_cfg, Arc::new(FileMutationQueue::new())).unwrap());
    let hub_audit = Arc::new(AuditLogger::new(None));
    let (hub_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let hub_cluster = ClusterManager::new(
        &hub_cfg,
        Arc::new(hub_id),
        &[],
        hub_reg.clone(),
        hub_audit.clone(),
    );
    hub_reg.attach_cluster(Arc::downgrade(&hub_cluster));
    let hub_dispatcher = McpDispatcher::new(hub_reg.clone(), hub_audit);

    let invite = hub_cluster
        .mint_enrollment_ticket_with_options(300, None, Some(SecurityMode::Full), false)
        .unwrap();

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let hub_app = build_cluster_only_router(hub_cluster.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            hub_listener,
            hub_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = stop_rx.await;
        })
        .await;
    });

    let mut worker_cfg = Config {
        workspaces: vec![WorkspaceProfile {
            id: "perch-rs".to_string(),
            alias: "perch-rs".to_string(),
            path: worker_ws.clone(),
            mode: SecurityMode::Full,
            require_git_repo_for_write: true,
        }],
        ..Config::default()
    };
    worker_cfg.ensure_workspaces_populated();
    worker_cfg.cluster.node_id = "haoran-worker".to_string();
    worker_cfg.cluster.node_alias = "haoran-worker".to_string();
    worker_cfg.cluster.lan_discovery = false;

    let worker_reg = Arc::new(
        ToolRegistry::from_config(&worker_cfg, Arc::new(FileMutationQueue::new())).unwrap(),
    );
    let (worker_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
    let worker_cluster = ClusterManager::new(
        &worker_cfg,
        Arc::new(worker_id),
        &[],
        worker_reg.clone(),
        Arc::new(AuditLogger::new(None)),
    );
    worker_reg.attach_cluster(Arc::downgrade(&worker_cluster));
    worker_cluster
        .add_upstream_from_ticket(&invite.join_uri, Some("cloud-hub"), Vec::new())
        .unwrap();

    for _ in 0..80 {
        if hub_cluster.remote_workspace_count() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(hub_cluster.remote_workspace_count(), 1);

    // 1. Non-existent `subpath` on remote worker is rejected upfront during `start_task`
    let bad_sub = hub_dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "start_task",
                    "arguments": {
                        "node": "haoran-worker",
                        "workspace": "perch-rs",
                        "subpath": "DoesNotExist",
                        "title": "Bad subpath test"
                    }
                }
            }))
            .unwrap(),
            None,
            Some("remote-agent"),
        )
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(&bad_sub).unwrap()["result"]["isError"],
        json!(true)
    );

    // 2. Valid `subpath: "Preen"` probes `remote_dirty.rs` over E2EE tunnel and fences remote execution!
    let good_start = hub_dispatcher
        .handle_request_with_client(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "start_task",
                    "arguments": {
                        "node": "haoran-worker",
                        "workspace": "perch-rs",
                        "subpath": "Preen",
                        "title": "Remote Preen feature"
                    }
                }
            }))
            .unwrap(),
            None,
            Some("remote-agent"),
        )
        .await
        .unwrap();
    let start_json: Value = serde_json::from_str(
        serde_json::to_value(&good_start).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let tid = start_json["taskId"].as_str().unwrap().to_string();
    assert!(
        start_json["recentExternalDirtyFiles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["workspacePath"] == json!("Preen/src/remote_dirty.rs"))
    );

    // Remote `bash` runs in `<worker_ws>/Preen`
    let (shell_tool, pwd_cmd) = if cfg!(windows) {
        ("powershell", "(Get-Location).Path")
    } else {
        ("bash", "pwd")
    };
    let remote_pwd = hub_reg
        .call_detailed_with_context(
            shell_tool,
            json!({ "task_id": tid, "command": pwd_cmd }),
            None,
            Some("remote-agent"),
        )
        .await
        .unwrap()
        .output;
    assert!(first_text(&remote_pwd).trim().replace('\\', "/").ends_with("/Preen"));

    // Remote `write` inside `Preen/` succeeds, while `../Waldo/...` is blocked across tunnel!
    let remote_write_ok = hub_reg
        .call_detailed_with_context(
            "write",
            json!({ "task_id": tid, "path": "src/ok.rs", "content": "pub fn ok() {}\n" }),
            None,
            Some("remote-agent"),
        )
        .await
        .unwrap()
        .output;
    assert!(remote_write_ok.is_error.is_none());
    assert!(preen_dir.join("src/ok.rs").is_file());

    let remote_write_blocked = hub_reg
        .call_detailed_with_context(
            "write",
            json!({ "task_id": tid, "path": "../Waldo/src/lib.rs", "content": "clobber\n" }),
            None,
            Some("remote-agent"),
        )
        .await
        .unwrap();
    assert_eq!(remote_write_blocked.audit_status, "denied");
    assert_eq!(
        std::fs::read_to_string(waldo_dir.join("src/lib.rs")).unwrap(),
        "// sibling repo\n"
    );

    worker_cluster.stop_background_tasks();
    hub_cluster.stop_background_tasks();
    let _ = stop_tx.send(());
}
