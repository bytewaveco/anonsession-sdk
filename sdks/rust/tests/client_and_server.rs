mod common;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anonsession::{
    base64url_encode, AnonSessionClient, AnonSessionClientOptions, AnonSessionError,
    AnonSessionServer, AnonSessionServerOptions, AppSession, AuthenticatedUserInput, ClaimOptions,
    ClaimOutcomeKind, HandoffStatus, MemoryStorage, ServerMintSessionOptions, SessionTransport,
    SessionType, StartRedirectClaimOptions, TokenStorage,
};
use common::{start_mock_server, start_mock_server_async, CapturedRequest, MockResponse};
use http::{HeaderMap, HeaderValue};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::SigningKey as P256SigningKey;
use rand::rngs::OsRng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn now_sec() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[tokio::test]
async fn client_coalescing_transient_503_pow_handoff_and_terminal_claimed_state() {
    let mint_calls = Arc::new(AtomicUsize::new(0));
    let refresh_mode = Arc::new(Mutex::new("ok".to_string()));
    let handoff_outcome = Arc::new(Mutex::new("pending".to_string()));
    let recorded_challenge = Arc::new(Mutex::new(Option::<String>::None));
    let require_pow = Arc::new(AtomicBool::new(false));

    let mint_calls_srv = Arc::clone(&mint_calls);
    let refresh_mode_srv = Arc::clone(&refresh_mode);
    let handoff_outcome_srv = Arc::clone(&handoff_outcome);
    let recorded_challenge_srv = Arc::clone(&recorded_challenge);
    let require_pow_srv = Arc::clone(&require_pow);

    let base_url = start_mock_server(move |req| {
        let body: Value = serde_json::from_str(&req.body).unwrap_or(Value::Null);
        let now = now_sec();

        match req.path.as_str() {
            "/v1/challenges/pow" => MockResponse::json(
                200,
                json!({
                    "challenge": "pow_rust_42",
                    "difficulty": 8,
                    "algorithm": "sha256-leading-zero-bits",
                    "expires_at": now + 120
                }),
            ),
            "/v1/sessions" => {
                if require_pow_srv.load(Ordering::SeqCst) && body.get("pow_nonce").is_none() {
                    return MockResponse::json(
                        403,
                        json!({"code": "challenge_required", "message": "PoW required"}),
                    );
                }
                if let Some(nonce) = body.get("pow_nonce").and_then(Value::as_str) {
                    let ch = body.get("pow_challenge").and_then(Value::as_str).unwrap();
                    let digest = Sha256::digest(format!("{ch}:{nonce}").as_bytes());
                    assert_eq!(digest[0], 0);
                }
                let n = mint_calls_srv.fetch_add(1, Ordering::SeqCst) + 1;
                MockResponse::json(
                    201,
                    json!({
                        "principal_id": format!("prn_guest_{n}"),
                        "access_token": format!("jwt_guest_{n}"),
                        "refresh_token": format!("asr_guest_{n}"),
                        "token_type": "Bearer",
                        "expires_in": 600,
                        "expires_at": now + 600,
                        "alg": "ES256",
                        "deduped": false
                    }),
                )
            }
            "/v1/sessions/refresh" => {
                let mode = refresh_mode_srv.lock().unwrap().clone();
                if mode == "503" {
                    return MockResponse::json(
                        503,
                        json!({"code": "service_unavailable", "message": "down"}),
                    );
                }
                if mode == "401_expired" {
                    return MockResponse::json(
                        401,
                        json!({"code": "refresh_token_expired", "message": "expired"}),
                    );
                }
                MockResponse::json(
                    200,
                    json!({
                        "principal_id": "prn_guest_1",
                        "access_token": "jwt_refreshed_1",
                        "refresh_token": "asr_refreshed_1",
                        "token_type": "Bearer",
                        "expires_in": 600,
                        "expires_at": now + 600,
                        "alg": "ES256"
                    }),
                )
            }
            "/v1/claims/handoff" => {
                *recorded_challenge_srv.lock().unwrap() = body
                    .get("code_challenge")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                MockResponse::json(
                    201,
                    json!({
                        "handoff_id": "clm_1",
                        "claim_code": "ABCD-EFGH",
                        "expires_at": now + 600
                    }),
                )
            }
            "/v1/claims/handoff/poll" => {
                let secret = body
                    .get("handoff_secret")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let expected = recorded_challenge_srv.lock().unwrap().clone().unwrap();
                assert_eq!(hex::encode(Sha256::digest(secret.as_bytes())), expected);

                if *handoff_outcome_srv.lock().unwrap() == "pending" {
                    return MockResponse::json(200, json!({"status": "pending", "claim": null}));
                }
                MockResponse::json(
                    200,
                    json!({
                        "status": "redeemed",
                        "claim": {
                            "outcome": "merged",
                            "principal_id": "prn_existing",
                            "merged_from_principal_id": "prn_guest_1",
                            "provider": "workos",
                            "provider_user_id": "user_1",
                            "context_json": "{}",
                            "should_write_external_id": false,
                            "idempotent_replay": false
                        }
                    }),
                )
            }
            _ => MockResponse::json(404, json!({"code": "not_found"})),
        }
    })
    .await;

    let storage = Arc::new(MemoryStorage::new());
    let mut opts = AnonSessionClientOptions::new("pk_test");
    opts.base_url = base_url.clone();
    opts.storage = Some(storage.clone());
    let client = Arc::new(AnonSessionClient::new(opts));

    // Concurrent ensure_session calls coalesce into a single mint
    let c1 = Arc::clone(&client);
    let c2 = Arc::clone(&client);
    let (a, b) = tokio::join!(c1.ensure_session(), c2.ensure_session());
    assert_eq!(mint_calls.load(Ordering::SeqCst), 1);
    assert_eq!(a.unwrap().principal_id, "prn_guest_1");
    assert_eq!(b.unwrap().principal_id, "prn_guest_1");

    // Transient 503 preserves existing visitor principal and stored refresh token
    client
        .hydrate("prn_guest_1", "jwt_stale", Some("asr_guest_1"), 1)
        .await;
    *refresh_mode.lock().unwrap() = "503".into();
    let err = client.ensure_session().await.unwrap_err();
    assert_eq!(err.status, 503);
    assert_eq!(mint_calls.load(Ordering::SeqCst), 1);
    assert_eq!(client.principal_id().await.as_deref(), Some("prn_guest_1"));
    assert_eq!(
        storage.get_item("anonsession.refresh_token").as_deref(),
        Some("asr_guest_1")
    );

    // PKCE handoff enters terminal claimed state and clears refresh token
    *refresh_mode.lock().unwrap() = "ok".into();
    client.ensure_session().await.unwrap();
    let handoff = client.start_handoff().await.unwrap();
    assert_eq!(
        client.poll_handoff(&handoff).await.unwrap().status,
        HandoffStatus::Pending
    );

    *handoff_outcome.lock().unwrap() = "merged".into();
    let poll = client.poll_handoff(&handoff).await.unwrap();
    assert_eq!(poll.status, HandoffStatus::Redeemed);
    assert!(client.is_claimed().await);
    assert_eq!(client.principal_id().await.as_deref(), Some("prn_existing"));
    assert_eq!(storage.get_item("anonsession.refresh_token"), None);

    let claimed_err = client.ensure_session().await.unwrap_err();
    assert_eq!(claimed_err.code, "session_already_claimed");
    assert_eq!(mint_calls.load(Ordering::SeqCst), 1);

    // Reset + auto-PoW challenge flow
    require_pow.store(true, Ordering::SeqCst);
    client.reset().await;
    let fresh = client.ensure_session().await.unwrap();
    assert_eq!(fresh.principal_id, "prn_guest_2");

    // Polling the previous session's handoff must NOT overwrite session 2 or delete its refresh token
    client.poll_handoff(&handoff).await.unwrap();
    assert!(!client.is_claimed().await);
    assert_eq!(client.principal_id().await.as_deref(), Some("prn_guest_2"));
    assert_eq!(
        storage.get_item("anonsession.refresh_token").as_deref(),
        Some("asr_guest_2")
    );

    // Hydrating a different principal without a refresh token removes the prior principal's token
    client
        .hydrate("prn_other", "jwt_other", None, now_sec() + 600)
        .await;
    assert_eq!(storage.get_item("anonsession.refresh_token"), None);
}

#[tokio::test]
async fn client_cookie_transport_persists_cookie_and_refresh_respects_concurrent_claim() {
    let seen_refresh_cookies = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let seen_refresh_srv = Arc::clone(&seen_refresh_cookies);
    let gate_refresh = Arc::new(AtomicBool::new(false));
    let gate_refresh_srv = Arc::clone(&gate_refresh);
    let refresh_entered = Arc::new(tokio::sync::Notify::new());
    let refresh_entered_srv = Arc::clone(&refresh_entered);
    let release_refresh = Arc::new(tokio::sync::Notify::new());
    let release_refresh_srv = Arc::clone(&release_refresh);

    let base_url = start_mock_server_async(move |req| {
        let seen_refresh_srv = Arc::clone(&seen_refresh_srv);
        let gate_refresh_srv = Arc::clone(&gate_refresh_srv);
        let refresh_entered_srv = Arc::clone(&refresh_entered_srv);
        let release_refresh_srv = Arc::clone(&release_refresh_srv);
        Box::pin(async move {
            let now = now_sec();
            match req.path.as_str() {
                "/v1/sessions" => MockResponse::json(
                    201,
                    json!({
                        "principal_id": "prn_cookie_1",
                        "access_token": "jwt_cookie_1",
                        "refresh_token": null,
                        "token_type": "Bearer",
                        "expires_in": 600,
                        "expires_at": now + 600,
                        "alg": "ES256",
                        "deduped": false
                    }),
                )
                .with_header("Set-Cookie", "as_refresh=asr_cookie_1; HttpOnly; Path=/"),
                "/v1/sessions/refresh" => {
                    seen_refresh_srv
                        .lock()
                        .unwrap()
                        .push(req.headers.get("cookie").cloned());
                    if gate_refresh_srv.load(Ordering::SeqCst) {
                        refresh_entered_srv.notify_one();
                        release_refresh_srv.notified().await;
                    }
                    if !req.headers.contains_key("cookie") {
                        return MockResponse::json(
                            401,
                            json!({"code": "missing_refresh_token", "message": "missing cookie"}),
                        );
                    }
                    MockResponse::json(
                        200,
                        json!({
                            "principal_id": "prn_cookie_1",
                            "access_token": "jwt_cookie_2",
                            "refresh_token": null,
                            "token_type": "Bearer",
                            "expires_in": 600,
                            "expires_at": now + 600,
                            "alg": "ES256"
                        }),
                    )
                }
                "/v1/claims/handoff" => MockResponse::json(
                    201,
                    json!({
                        "handoff_id": "clm_cookie_1",
                        "claim_code": "WXYZ-1234",
                        "expires_at": now + 600
                    }),
                ),
                "/v1/claims/handoff/poll" => MockResponse::json(
                    200,
                    json!({
                        "status": "redeemed",
                        "claim": {
                            "outcome": "promoted",
                            "principal_id": "prn_cookie_1",
                            "merged_from_principal_id": null,
                            "provider": "workos",
                            "provider_user_id": "user_cookie",
                            "context_json": "{}",
                            "should_write_external_id": true,
                            "idempotent_replay": false
                        }
                    }),
                ),
                _ => MockResponse::json(404, json!({"code": "not_found"})),
            }
        })
    })
    .await;

    let mut opts = AnonSessionClientOptions::new("pk_test");
    opts.base_url = base_url;
    opts.transport = SessionTransport::Cookie;
    let client = Arc::new(AnonSessionClient::new(opts));

    // Default cookie-mode client persists Set-Cookie and sends it on refresh
    let s1 = client.ensure_session().await.unwrap();
    assert_eq!(s1.principal_id, "prn_cookie_1");
    let refreshed = client.refresh().await.unwrap();
    assert_eq!(refreshed.access_token, "jwt_cookie_2");
    let cookies = seen_refresh_cookies.lock().unwrap().clone();
    assert!(cookies[1]
        .as_deref()
        .unwrap_or("")
        .contains("as_refresh=asr_cookie_1"));

    // Concurrent poll_handoff redeeming during an in-flight refresh keeps claimed state terminal
    let handoff = client.start_handoff().await.unwrap();
    gate_refresh.store(true, Ordering::SeqCst);
    let c_refresh = Arc::clone(&client);
    let refresh_task = tokio::spawn(async move { c_refresh.refresh().await });
    refresh_entered.notified().await;

    let poll_res = client.poll_handoff(&handoff).await.unwrap();
    assert_eq!(poll_res.status, HandoffStatus::Redeemed);
    assert!(client.is_claimed().await);

    release_refresh.notify_one();
    let err = refresh_task.await.unwrap().unwrap_err();
    assert_eq!(err.code, "session_already_claimed");
    assert!(client.is_claimed().await);
}

#[tokio::test]
async fn server_verify_resolve_claims_hooks_and_cookie_isolation() {
    let sk = P256SigningKey::random(&mut OsRng);
    let pk = sk.verifying_key().to_encoded_point(false);
    let jwk = json!({
        "kty": "EC",
        "crv": "P-256",
        "kid": "kid_srv",
        "alg": "ES256",
        "use": "sig",
        "x": base64url_encode(pk.x().unwrap()),
        "y": base64url_encode(pk.y().unwrap()),
    });

    let recorded = Arc::new(Mutex::new(Vec::<CapturedRequest>::new()));
    let resolve_calls = Arc::new(AtomicUsize::new(0));
    let merge_attempts = Arc::new(AtomicUsize::new(0));
    let fail_first_merge = Arc::new(AtomicBool::new(true));

    let recorded_srv = Arc::clone(&recorded);
    let resolve_calls_srv = Arc::clone(&resolve_calls);
    let merge_attempts_srv = Arc::clone(&merge_attempts);
    let jwk_srv = jwk.clone();

    let base_url = start_mock_server(move |req| {
        let body: Value = serde_json::from_str(&req.body).unwrap_or(Value::Null);
        recorded_srv.lock().unwrap().push(req.clone());
        let now = now_sec();

        match req.path.as_str() {
            "/v1/projects/prj_1/.well-known/jwks.json" => {
                MockResponse::json(200, json!({"keys": [jwk_srv]}))
            }
            "/v1/sessions" => MockResponse::json(
                201,
                json!({
                    "principal_id": "prn_tw_1",
                    "access_token": "jwt_tw_1",
                    "refresh_token": null,
                    "token_type": "Bearer",
                    "expires_in": 600,
                    "expires_at": now + 600,
                    "alg": "ES256",
                    "deduped": false
                }),
            )
            .with_header("Set-Cookie", "as_refresh=asr_cookie_1; HttpOnly"),
            "/v1/claims/redirect" => MockResponse::json(
                201,
                json!({
                    "ticket_id": "clm_r1",
                    "state": "st_123",
                    "expires_at": now + 600
                }),
            ),
            "/v1/claims/complete" => match body.get("mode").and_then(Value::as_str) {
                Some("redirect") => MockResponse::json(
                    200,
                    json!({
                        "outcome": "promoted",
                        "principal_id": "prn_guest_1",
                        "merged_from_principal_id": null,
                        "provider": body["provider"],
                        "provider_user_id": body["provider_user_id"],
                        "context_json": "{\"orgId\":\"org_grace\"}",
                        "should_write_external_id": true,
                        "idempotent_replay": false
                    }),
                )
                .with_header("Set-Cookie", "as_refresh=; Max-Age=0; Path=/; HttpOnly"),
                Some("deferred") => {
                    if body.get("verified_email").is_none() {
                        return MockResponse::json(
                            403,
                            json!({
                                "code": "email_verification_required",
                                "message": "verified email required"
                            }),
                        );
                    }
                    let replay = merge_attempts_srv.load(Ordering::SeqCst) > 0;
                    MockResponse::json(
                        200,
                        json!({
                            "outcome": "merged",
                            "principal_id": "prn_guest_1",
                            "merged_from_principal_id": "prn_guest_2",
                            "provider": body["provider"],
                            "provider_user_id": body["provider_user_id"],
                            "context_json": "{}",
                            "should_write_external_id": false,
                            "idempotent_replay": replay
                        }),
                    )
                }
                _ => MockResponse::json(400, json!({"code": "bad_mode"})),
            },
            "/v1/principals/resolve" => {
                resolve_calls_srv.fetch_add(1, Ordering::SeqCst);
                MockResponse::json(
                    200,
                    json!({
                        "found": true,
                        "principal_id": "prn_guest_1",
                        "external_id_synced": false
                    }),
                )
            }
            _ => MockResponse::json(404, json!({"code": "not_found"})),
        }
    })
    .await;

    let now = now_sec();
    let header_b64 = base64url_encode(
        json!({"alg": "ES256", "kid": "kid_srv"})
            .to_string()
            .as_bytes(),
    );
    let payload_b64 = base64url_encode(
        json!({
            "iss": format!("{base_url}/v1/projects/prj_1"),
            "sub": "prn_guest_1",
            "aud": "prj_1",
            "iat": now,
            "exp": now + 600,
            "jti": "tok_1",
            "anon": true,
            "sid": "rfs_1",
            "ctx": { "orgId": "org_grace" }
        })
        .to_string()
        .as_bytes(),
    );
    let sig: p256::ecdsa::Signature = sk.sign(format!("{header_b64}.{payload_b64}").as_bytes());
    let guest_jwt = format!(
        "{header_b64}.{payload_b64}.{}",
        base64url_encode(&sig.to_bytes())
    );

    let merge_attempts_hook = Arc::clone(&merge_attempts);
    let fail_first_hook = Arc::clone(&fail_first_merge);
    let promoted_count = Arc::new(AtomicUsize::new(0));
    let promoted_count_hook = Arc::clone(&promoted_count);

    let mut srv_opts = AnonSessionServerOptions::new("prj_1", "sk_test");
    srv_opts.base_url = base_url.clone();
    srv_opts.on_promote = Some(Arc::new(move |_ev| {
        let count = Arc::clone(&promoted_count_hook);
        Box::pin(async move {
            count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }));
    srv_opts.on_merge = Some(Arc::new(move |_ev| {
        let attempts = Arc::clone(&merge_attempts_hook);
        let fail_first = Arc::clone(&fail_first_hook);
        Box::pin(async move {
            attempts.fetch_add(1, Ordering::SeqCst);
            if fail_first.swap(false, Ordering::SeqCst) {
                return Err(AnonSessionError::new(500, "db_error", "transient DB error"));
            }
            Ok(())
        })
    }));
    let anon = AnonSessionServer::new(srv_opts);

    // Local zero-hop verification works standalone
    let mut guest_headers = HeaderMap::new();
    guest_headers.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {guest_jwt}")).unwrap(),
    );
    let guest = anon.verify_request(&guest_headers).await.unwrap();
    assert_eq!(guest.principal_id, "prn_guest_1");
    assert_eq!(guest.context["orgId"], "org_grace");

    // Redirect claim extracts ONLY as_refresh into body and never leaks Cookie header
    let mut cookie_headers = HeaderMap::new();
    cookie_headers.insert(
        http::header::COOKIE,
        HeaderValue::from_static("as_refresh=asr_tok_1; app_session=do_not_leak"),
    );
    let ticket = anon
        .start_redirect_claim(Some(&cookie_headers), StartRedirectClaimOptions::default())
        .await
        .unwrap();
    assert_eq!(ticket.state, "st_123");
    {
        let reqs = recorded.lock().unwrap();
        let redir = reqs
            .iter()
            .find(|r| r.path == "/v1/claims/redirect")
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&redir.body).unwrap(),
            json!({"refresh_token": "asr_tok_1"})
        );
        assert!(!redir.headers.contains_key("cookie"));
    }

    let promoted = anon
        .claim(
            Some(&cookie_headers),
            ClaimOptions {
                provider: "workos".into(),
                user_id: "user_1".into(),
                state: Some(ticket.state),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(promoted.outcome, ClaimOutcomeKind::Promoted);
    assert!(promoted
        .clear_cookie_header
        .as_deref()
        .unwrap()
        .contains("Max-Age=0"));
    assert_eq!(promoted_count.load(Ordering::SeqCst), 1);

    // Unverified email must NOT be forwarded on deferred claim
    let unverified_err = anon
        .claim(
            None,
            ClaimOptions {
                provider: "workos".into(),
                user_id: "user_1".into(),
                email: Some("donor@grace.org".into()),
                email_verified: false,
                deferred_token: Some("dct_1".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(unverified_err.code, "email_verification_required");

    // Merge hook failure recovers on idempotent replay
    let first_err = anon
        .claim(
            None,
            ClaimOptions {
                provider: "workos".into(),
                user_id: "user_1".into(),
                email: Some("donor@grace.org".into()),
                email_verified: true,
                deferred_token: Some("dct_1".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(first_err.code, "db_error");
    assert_eq!(merge_attempts.load(Ordering::SeqCst), 1);

    let retried = anon
        .claim(
            None,
            ClaimOptions {
                provider: "workos".into(),
                user_id: "user_1".into(),
                email: Some("donor@grace.org".into()),
                email_verified: true,
                deferred_token: Some("dct_1".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(retried.idempotent_replay);
    assert_eq!(
        retried.merged_from_principal_id.as_deref(),
        Some("prn_guest_2")
    );
    assert_eq!(merge_attempts.load(Ordering::SeqCst), 2);

    // Authenticated user beats guest Bearer JWT; prn_ external_id skips /resolve
    let shortcut = anon
        .resolve(
            &guest_headers,
            Some(&AuthenticatedUserInput {
                provider: "clerk".into(),
                user_id: "user_clerk_99".into(),
                external_id: Some("prn_direct_ext".into()),
                ..Default::default()
            }),
        )
        .await
        .unwrap()
        .unwrap();
    match shortcut {
        AppSession::Authenticated(s) => {
            assert_eq!(s.principal_id, "prn_direct_ext");
            assert!(s.principal_linked);
        }
        other => panic!("expected authenticated session, got {other:?}"),
    }
    assert_eq!(resolve_calls.load(Ordering::SeqCst), 0);

    // Non-prn_ external_id falls back to /v1/principals/resolve
    let looked_up = anon
        .resolve(
            &guest_headers,
            Some(&AuthenticatedUserInput {
                provider: "clerk".into(),
                user_id: "user_clerk_99".into(),
                external_id: Some("legacy_crm_42".into()),
                ..Default::default()
            }),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(looked_up.principal_id(), "prn_guest_1");
    assert_eq!(resolve_calls.load(Ordering::SeqCst), 1);

    // Server-side mint_session forwards Set-Cookie
    let minted = anon
        .mint_session(ServerMintSessionOptions {
            transport: SessionTransport::Cookie,
            dedupe_key: Some("twitch:viewer_1".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(minted.session.principal_id, "prn_tw_1");
    assert_eq!(
        minted.set_cookie.as_deref(),
        Some("as_refresh=asr_cookie_1; HttpOnly")
    );
}

#[tokio::test]
async fn session_type_client_pow_retry_server_principal_and_export() {
    let seen_client_bodies = Arc::new(Mutex::new(Vec::<Value>::new()));
    let seen_client_srv = Arc::clone(&seen_client_bodies);
    let pow_required = Arc::new(AtomicBool::new(true));
    let pow_required_srv = Arc::clone(&pow_required);

    let base_url = start_mock_server(move |req| {
        let body: Value = serde_json::from_str(&req.body).unwrap_or(Value::Null);
        let now = now_sec();
        match req.path.as_str() {
            "/v1/challenges/pow" => MockResponse::json(
                200,
                json!({
                    "challenge": "pow_rust_st",
                    "difficulty": 4,
                    "algorithm": "sha256-leading-zero-bits",
                    "expires_at": now + 120
                }),
            ),
            "/v1/sessions" => {
                seen_client_srv.lock().unwrap().push(body.clone());
                if body.get("session_type").and_then(Value::as_str) == Some("agent")
                    && body.get("pow_nonce").is_none()
                    && pow_required_srv.swap(false, Ordering::SeqCst)
                {
                    return MockResponse::json(
                        403,
                        json!({"code": "pow_required", "message": "PoW required"}),
                    );
                }
                MockResponse::json(
                    201,
                    json!({
                        "principal_id": "prn_st_1",
                        "access_token": "jwt_st_1",
                        "refresh_token": "asr_st_1",
                        "token_type": "Bearer",
                        "expires_in": 600,
                        "expires_at": now + 600,
                        "alg": "ES256",
                        "deduped": false,
                        "session_type": body.get("session_type").cloned().unwrap_or(Value::Null)
                    }),
                )
            }
            "/v1/principals/prn_st_1" => MockResponse::json(
                200,
                json!({
                    "id": "prn_st_1",
                    "project_id": "prj_1",
                    "status": "active",
                    "merged_into_id": null,
                    "context_json": "{}",
                    "created_at": 1000,
                    "last_seen_at": 1000,
                    "expires_at": 2000,
                    "claimed_at": null,
                    "session_type": "human"
                }),
            ),
            p if p.starts_with("/v1/principals/export") => MockResponse::json(
                200,
                json!({
                    "project_id": "prj_1",
                    "exported_at": 1000,
                    "principals": [
                        {
                            "id": "prn_st_1",
                            "state": "anonymous",
                            "merged_into_id": null,
                            "created_at": 1000,
                            "expires_at": 2000,
                            "claimed_at": null,
                            "session_type": "agent",
                            "identities": [],
                            "context": {}
                        },
                        {
                            "id": "prn_st_future",
                            "state": "anonymous",
                            "merged_into_id": null,
                            "created_at": 1000,
                            "expires_at": 2000,
                            "claimed_at": null,
                            "session_type": "future_label",
                            "identities": [],
                            "context": {}
                        }
                    ],
                    "next_cursor": null,
                    "has_more": false
                }),
            ),
            "/api/proxy-st" => {
                seen_client_srv.lock().unwrap().push(body.clone());
                MockResponse::json(
                    201,
                    json!({
                        "principal_id": "prn_proxy_st",
                        "access_token": "jwt_proxy_st",
                        "refresh_token": "asr_proxy_st",
                        "token_type": "Bearer",
                        "expires_in": 600,
                        "expires_at": now + 600,
                        "alg": "ES256",
                        "deduped": false,
                        "session_type": "future_label"
                    }),
                )
            }
            _ => MockResponse::json(404, json!({"code": "not_found"})),
        }
    })
    .await;

    let mut opts = AnonSessionClientOptions::new("pk_test");
    opts.base_url = base_url.clone();
    opts.session_type = Some(SessionType::Agent);
    let client = AnonSessionClient::new(opts);
    client.ensure_session().await.unwrap();

    let mut proxy_opts = AnonSessionClientOptions::new("pk_test");
    proxy_opts.base_url = base_url.clone();
    proxy_opts.mint_endpoint = Some(format!("{base_url}/api/proxy-st"));
    proxy_opts.session_type = Some(SessionType::Human);
    let proxy_client = AnonSessionClient::new(proxy_opts);
    assert_eq!(
        proxy_client.ensure_session().await.unwrap().principal_id,
        "prn_proxy_st"
    );

    let mut srv_opts = AnonSessionServerOptions::new("prj_1", "sk_test");
    srv_opts.base_url = base_url;
    let server = AnonSessionServer::new(srv_opts);

    let minted = server
        .mint_session(ServerMintSessionOptions {
            session_type: Some(SessionType::Human),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(minted.session.session_type, Some(SessionType::Human));

    let minted_unset = server
        .mint_session(ServerMintSessionOptions::default())
        .await
        .unwrap();
    assert_eq!(minted_unset.session.session_type, None);

    let principal = server.get_principal("prn_st_1").await.unwrap();
    assert_eq!(principal.session_type, Some(SessionType::Human));

    let exported = server.export_principals(Default::default()).await.unwrap();
    assert_eq!(
        exported.principals[0].session_type,
        Some(SessionType::Agent)
    );
    assert_eq!(exported.principals[1].session_type, None);

    let bodies = seen_client_bodies.lock().unwrap();
    assert_eq!(bodies.len(), 5);
    assert_eq!(bodies[0]["session_type"], "agent");
    assert_eq!(bodies[1]["session_type"], "agent");
    assert!(bodies[1].get("pow_nonce").is_some());
    assert_eq!(bodies[2]["session_type"], "human");
    assert_eq!(bodies[3]["session_type"], "human");
    assert!(bodies[4].get("session_type").is_none());
}
