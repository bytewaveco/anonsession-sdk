//! Handoff preview, export, JWKS options and lookup caching on `AnonSessionServer`.

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anonsession::{
    base64url_encode, AnonSessionClient, AnonSessionClientOptions, AnonSessionServer,
    AnonSessionServerOptions, AppSession, AuthenticatedSession, AuthenticatedUserInput,
    ClaimOptions, ExportPrincipalsOptions, ExportedIdentity, ExportedPrincipal,
    ExportedPrincipalState, HandoffPreviewResult, HandoffStatus, PrincipalExportFilter,
    StartHandoffOptions,
};
use common::{start_mock_server, start_mock_server_async, MockResponse};
use http::HeaderMap;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::SigningKey;
use rand::rngs::OsRng;
use serde_json::{json, Value};

const JWKS: &str = "/v1/projects/prj_1/.well-known/jwks.json";
const RESOLVE: &str = "/v1/principals/resolve";
const CLAIM: &str = "/v1/claims/complete";

fn options(base_url: &str) -> AnonSessionServerOptions {
    let mut opts = AnonSessionServerOptions::new("prj_1", "sk_test");
    opts.base_url = base_url.to_string();
    opts
}

/// API where the user has no link until they claim `prn_guest`.
struct FakeApi {
    base_url: String,
    key: SigningKey,
    calls: Arc<Mutex<Vec<String>>>,
    failing: Arc<Mutex<Option<&'static str>>>,
}

impl FakeApi {
    async fn start() -> Self {
        let key = SigningKey::random(&mut OsRng);
        let point = key.verifying_key().to_encoded_point(false);
        let jwks = json!({"keys": [{
            "kty": "EC", "crv": "P-256", "kid": "kid-1", "alg": "ES256",
            "x": base64url_encode(point.x().unwrap()),
            "y": base64url_encode(point.y().unwrap()),
        }]});
        let calls = Arc::new(Mutex::new(Vec::new()));
        let failing = Arc::new(Mutex::new(None));
        let (calls_srv, failing_srv) = (Arc::clone(&calls), Arc::clone(&failing));
        let base_url = start_mock_server(move |req| {
            calls_srv.lock().unwrap().push(req.path.clone());
            if *failing_srv.lock().unwrap() == Some(req.path.as_str()) {
                return MockResponse::json(503, json!({}));
            }
            match req.path.as_str() {
                JWKS => MockResponse::json(200, jwks.clone()),
                RESOLVE => MockResponse::json(200, json!({"found": false, "principal_id": null})),
                CLAIM => MockResponse::json(
                    200,
                    json!({
                        "outcome": "promoted",
                        "principal_id": "prn_guest",
                        "merged_from_principal_id": null,
                        "provider": "workos",
                        "provider_user_id": "user_1",
                        "context_json": "{}",
                    }),
                ),
                other => panic!("unexpected request to {other}"),
            }
        })
        .await;
        Self {
            base_url,
            key,
            calls,
            failing,
        }
    }

    fn fail(&self, path: Option<&'static str>) {
        *self.failing.lock().unwrap() = path;
    }

    fn take_calls(&self) -> Vec<String> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }

    fn token(&self, expires_in: i64) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let encode = |v: Value| base64url_encode(v.to_string().as_bytes());
        let signing_input = format!(
            "{}.{}",
            encode(json!({"alg": "ES256", "kid": "kid-1"})),
            encode(json!({
                "iss": format!("{}/v1/projects/prj_1", self.base_url),
                "aud": "prj_1",
                "sub": "prn_guest",
                "iat": now,
                "exp": now + expires_in,
                "jti": "tok_1",
                "anon": true,
                "sid": "rfs_1",
                "ctx": {},
            }))
        );
        let sig: p256::ecdsa::Signature = self.key.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", base64url_encode(&sig.to_bytes()))
    }
}

async fn resolve(anon: &AnonSessionServer) -> AuthenticatedSession {
    let user = AuthenticatedUserInput {
        provider: "workos".into(),
        user_id: "user_1".into(),
        ..Default::default()
    };
    match anon.resolve(&HeaderMap::new(), Some(&user)).await.unwrap() {
        Some(AppSession::Authenticated(session)) => session,
        other => panic!("expected an authenticated session, got {other:?}"),
    }
}

async fn claim(anon: &AnonSessionServer) -> anonsession::Result<()> {
    let opts = ClaimOptions {
        provider: "workos".into(),
        user_id: "user_1".into(),
        claim_code: Some("K7M2-9P4Q".into()),
        ..Default::default()
    };
    anon.claim(None, opts).await.map(|_| ())
}

#[tokio::test]
async fn preview_handoff_returns_the_guest_or_the_api_error() {
    let base_url = start_mock_server(|req| {
        assert_eq!(
            (req.method.as_str(), req.path.as_str()),
            ("POST", "/v1/claims/handoff/preview")
        );
        assert_eq!(req.headers["authorization"], "Bearer sk_test");
        let body: Value = serde_json::from_str(&req.body).unwrap();
        if body != json!({"claim_code": "K7M2-9P4Q"}) {
            return MockResponse::json(404, json!({"error": {"code": "claim_code_not_found"}}));
        }
        MockResponse::json(
            200,
            json!({
                "handoff_id": "clm_1",
                "principal_id": "prn_1",
                "context": {"orgId": "org_1"},
                "expires_at": 1767070900,
                "status": "pending",
            }),
        )
    })
    .await;
    let anon = AnonSessionServer::new(options(&base_url));

    assert_eq!(
        anon.preview_handoff("K7M2-9P4Q").await.unwrap(),
        HandoffPreviewResult {
            handoff_id: "clm_1".into(),
            principal_id: "prn_1".into(),
            context: json!({"orgId": "org_1"}).as_object().unwrap().clone(),
            expires_at: 1767070900,
            status: HandoffStatus::Pending,
        }
    );
    let err = anon.preview_handoff("NOPE-NOPE").await.unwrap_err();
    assert_eq!(
        (err.status, err.code.as_str()),
        (404, "claim_code_not_found")
    );
}

#[tokio::test]
async fn export_principals_sends_filters_and_parses_links() {
    let paths = Arc::new(Mutex::new(Vec::new()));
    let paths_srv = Arc::clone(&paths);
    let base_url = start_mock_server(move |req| {
        assert_eq!(req.method, "GET");
        assert_eq!(req.headers["authorization"], "Bearer sk_test");
        paths_srv.lock().unwrap().push(req.path);
        MockResponse::json(
            200,
            json!({
                "project_id": "prj_1",
                "exported_at": 5,
                "principals": [
                    {
                        "id": "prn_1", "state": "claimed", "merged_into_id": null,
                        "created_at": 1, "expires_at": 9, "claimed_at": 2,
                        "identities": [
                            {"provider": "workos", "external_id": "user_1", "linked_at": 2}
                        ],
                        "context": {"plan": "pro"},
                    },
                    {
                        "id": "prn_2", "state": "merged", "merged_into_id": "prn_1",
                        "created_at": 1, "expires_at": 9, "claimed_at": null, "identities": [],
                    },
                ],
                "next_cursor": "prn_2",
                "has_more": true,
            }),
        )
    })
    .await;
    let anon = AnonSessionServer::new(options(&base_url));

    let page = anon
        .export_principals(ExportPrincipalsOptions::default())
        .await
        .unwrap();
    assert_eq!((page.project_id.as_str(), page.exported_at), ("prj_1", 5));
    assert_eq!(
        (page.next_cursor.as_deref(), page.has_more),
        (Some("prn_2"), true)
    );
    assert_eq!(
        page.principals,
        [
            ExportedPrincipal {
                id: "prn_1".into(),
                state: ExportedPrincipalState::Claimed,
                merged_into_id: None,
                created_at: 1,
                expires_at: 9,
                claimed_at: Some(2),
                session_type: None,
                identities: vec![ExportedIdentity {
                    provider: "workos".into(),
                    external_id: "user_1".into(),
                    linked_at: 2,
                }],
                context: json!({"plan": "pro"}).as_object().unwrap().clone(),
            },
            ExportedPrincipal {
                id: "prn_2".into(),
                state: ExportedPrincipalState::Merged,
                merged_into_id: Some("prn_1".into()),
                created_at: 1,
                expires_at: 9,
                claimed_at: None,
                session_type: None,
                identities: vec![],
                context: Default::default(),
            },
        ]
    );

    anon.export_principals(ExportPrincipalsOptions {
        limit: Some(500),
        cursor: Some("a&b".into()),
        state: Some(PrincipalExportFilter::Claimed),
    })
    .await
    .unwrap();
    assert_eq!(
        *paths.lock().unwrap(),
        [
            "/v1/principals/export",
            "/v1/principals/export?limit=500&cursor=a%26b&state=claimed",
        ]
    );
}

#[tokio::test]
async fn resolve_caches_not_found_until_claim() {
    let api = FakeApi::start().await;
    let anon = AnonSessionServer::new(options(&api.base_url));
    for _ in 0..3 {
        let actor = resolve(&anon).await;
        assert_eq!(
            (actor.principal_id.as_str(), actor.principal_linked),
            ("user_1", false)
        );
    }
    assert_eq!(api.take_calls(), [RESOLVE]);

    claim(&anon).await.unwrap();
    let actor = resolve(&anon).await;
    assert_eq!(
        (actor.principal_id.as_str(), actor.principal_linked),
        ("prn_guest", true)
    );
}

#[tokio::test]
async fn resolve_not_found_cache_can_be_shortened_or_disabled() {
    for ttl in [Duration::ZERO, Duration::from_millis(1)] {
        let api = FakeApi::start().await;
        let mut opts = options(&api.base_url);
        opts.resolve_not_found_cache_ttl = ttl;
        let anon = AnonSessionServer::new(opts);
        resolve(&anon).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        resolve(&anon).await;
        assert_eq!(api.take_calls(), [RESOLVE, RESOLVE], "ttl {ttl:?}");
    }
}

#[tokio::test]
async fn failed_claim_clears_not_found() {
    let api = FakeApi::start().await;
    let anon = AnonSessionServer::new(options(&api.base_url));
    resolve(&anon).await;
    api.fail(Some(CLAIM));
    claim(&anon).await.unwrap_err();
    resolve(&anon).await;
    assert_eq!(api.take_calls(), [RESOLVE, CLAIM, RESOLVE]);
}

#[tokio::test]
async fn delete_principal_forgets_its_link() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let requests_srv = Arc::clone(&requests);
    let base_url = start_mock_server(move |req| {
        let mut seen = requests_srv.lock().unwrap();
        seen.push(format!("{} {}", req.method, req.path));
        assert_eq!(req.headers["authorization"], "Bearer sk_test");
        let linked = seen.len() == 1;
        match req.path.as_str() {
            RESOLVE => MockResponse::json(
                200,
                json!({"found": linked, "principal_id": linked.then_some("prn_1")}),
            ),
            "/v1/principals/prn_1" => {
                MockResponse::json(200, json!({"deleted": true, "principal_id": "prn_1"}))
            }
            _ => MockResponse::json(
                404,
                json!({"code": "principal_not_found", "message": "gone"}),
            ),
        }
    })
    .await;
    let anon = AnonSessionServer::new(options(&base_url));

    assert_eq!(resolve(&anon).await.principal_id, "prn_1");
    anon.delete_principal("prn_1").await.unwrap();
    assert!(!resolve(&anon).await.principal_linked);
    let err = anon.delete_principal("a/b").await.unwrap_err();
    assert_eq!(
        (err.status, err.code.as_str()),
        (404, "principal_not_found")
    );
    assert_eq!(
        *requests.lock().unwrap(),
        [
            "POST /v1/principals/resolve",
            "DELETE /v1/principals/prn_1",
            "POST /v1/principals/resolve",
            "DELETE /v1/principals/a%2Fb",
        ]
    );
}

#[tokio::test]
async fn handoff_email_binding_reaches_the_api() {
    let bodies = Arc::new(Mutex::new(Vec::<Value>::new()));
    let bodies_srv = Arc::clone(&bodies);
    let base_url = start_mock_server(move |req| {
        if req.path != "/v1/sessions" {
            let body = serde_json::from_str(&req.body).unwrap();
            bodies_srv.lock().unwrap().push(body);
        }
        MockResponse::json(
            200,
            json!({
                "principal_id": "prn_1", "access_token": "jwt", "refresh_token": "asr_1",
                "token_type": "Bearer", "expires_in": 600, "expires_at": 4102444800_i64,
                "alg": "ES256", "deduped": false, "handoff_id": "clm_1", "claim_code": "K7M2-9P4Q",
                "outcome": "promoted", "merged_from_principal_id": null, "provider": "workos",
                "provider_user_id": "user_1", "context_json": "{}",
            }),
        )
    })
    .await;
    let mut client_opts = AnonSessionClientOptions::new("pk_test");
    client_opts.base_url = base_url.clone();
    let client = AnonSessionClient::new(client_opts);
    client.start_handoff().await.unwrap();
    client
        .start_handoff_with_options(StartHandoffOptions {
            expected_email: Some("ada@example.com".into()),
        })
        .await
        .unwrap();

    let anon = AnonSessionServer::new(options(&base_url));
    for email_verified in [false, true] {
        let opts = ClaimOptions {
            provider: "workos".into(),
            user_id: "user_1".into(),
            claim_code: Some("K7M2-9P4Q".into()),
            email: Some("ada@example.com".into()),
            email_verified,
            ..Default::default()
        };
        anon.claim(None, opts).await.unwrap();
    }

    let bodies = bodies.lock().unwrap();
    assert_eq!(bodies[0].get("expected_email"), None);
    assert_eq!(bodies[1]["expected_email"], "ada@example.com");
    assert_eq!(bodies[2].get("verified_email"), None);
    assert_eq!(bodies[3]["verified_email"], "ada@example.com");
}

#[tokio::test]
async fn jwks_cache_ttl_and_manual_refresh() {
    let api = FakeApi::start().await;
    let token = api.token(600);

    let anon = AnonSessionServer::new(options(&api.base_url));
    anon.verify_token(&token).await.unwrap();
    anon.verify_token(&token).await.unwrap();
    assert_eq!(api.take_calls().len(), 1);
    anon.refresh_jwks().await.unwrap();
    assert_eq!(api.take_calls().len(), 1);

    // The cached keys survive a failed refresh.
    api.fail(Some(JWKS));
    let err = anon.refresh_jwks().await.unwrap_err();
    assert_eq!(err.code, "jwks_fetch_failed");
    anon.verify_token(&token).await.unwrap();

    api.fail(None);
    api.take_calls();
    let mut opts = options(&api.base_url);
    opts.jwks_cache_ttl = Duration::ZERO;
    let uncached = AnonSessionServer::new(opts);
    uncached.verify_token(&token).await.unwrap();
    uncached.verify_token(&token).await.unwrap();
    assert_eq!(api.take_calls().len(), 2);
}

#[tokio::test]
async fn jwks_stale_if_error_limits_outage_use() {
    for (stale, verifies) in [(Duration::from_secs(3600), true), (Duration::ZERO, false)] {
        let api = FakeApi::start().await;
        let mut opts = options(&api.base_url);
        opts.jwks_cache_ttl = Duration::ZERO;
        opts.jwks_stale_if_error = stale;
        let anon = AnonSessionServer::new(opts);
        anon.refresh_jwks().await.unwrap();
        api.fail(Some(JWKS));
        let result = anon.verify_token(&api.token(600)).await;
        assert_eq!(result.is_ok(), verifies, "stale {stale:?}: {result:?}");
    }
}

#[tokio::test]
async fn clock_skew_is_configurable() {
    let api = FakeApi::start().await;
    let token = api.token(-10);
    for (skew, verifies) in [(None, true), (Some(Duration::from_secs(5)), false)] {
        let mut opts = options(&api.base_url);
        opts.clock_skew = skew.unwrap_or(opts.clock_skew);
        let result = AnonSessionServer::new(opts).verify_token(&token).await;
        assert_eq!(result.is_ok(), verifies, "skew {skew:?}: {result:?}");
    }
}

#[tokio::test]
async fn delete_principal_blocks_delayed_lookup_from_restoring_cache() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let lookups = Arc::new(AtomicUsize::new(0));
    let (started_srv, release_srv, lookups_srv) = (
        Arc::clone(&started),
        Arc::clone(&release),
        Arc::clone(&lookups),
    );

    let base_url = start_mock_server_async(move |req| {
        let started = Arc::clone(&started_srv);
        let release = Arc::clone(&release_srv);
        let lookups = Arc::clone(&lookups_srv);
        Box::pin(async move {
            if req.method == "DELETE" {
                return MockResponse::json(200, json!({"deleted": true, "principal_id": "prn_1"}));
            }
            let call = lookups.fetch_add(1, Ordering::SeqCst) + 1;
            if call == 1 {
                started.notify_one();
                release.notified().await;
                return MockResponse::json(200, json!({"found": true, "principal_id": "prn_1"}));
            }
            MockResponse::json(200, json!({"found": false, "principal_id": null}))
        })
    })
    .await;

    let anon = Arc::new(AnonSessionServer::new(options(&base_url)));
    let anon_task = Arc::clone(&anon);
    let resolve_task = tokio::spawn(async move { resolve(&anon_task).await });

    started.notified().await;
    anon.delete_principal("prn_1").await.unwrap();
    release.notify_one();

    let first = resolve_task.await.unwrap();
    assert!(!first.principal_linked);
    assert_eq!(first.principal_id, "user_1");

    // Next resolve must not hit a restored cache entry for the deleted principal.
    let second = resolve(&anon).await;
    assert_eq!(second, first);
    assert!(lookups.load(Ordering::SeqCst) >= 3);
}
