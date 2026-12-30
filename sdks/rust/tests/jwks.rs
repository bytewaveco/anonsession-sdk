mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anonsession::{
    base64url_encode, peek_unverified_jwt_claims, AnonJwtClaims, JwksVerifier, JwksVerifierOptions,
    VerifyJwtOptions,
};
use common::{start_mock_server, MockResponse};
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::SigningKey as P256SigningKey;
use rand::rngs::OsRng;
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::signature::{RandomizedSigner as _, SignatureEncoding as _};
use rsa::traits::PublicKeyParts as _;
use rsa::RsaPrivateKey;
use serde_json::{json, Value};
use sha2::Sha256;

fn now_sec() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn make_jwt(header: Value, payload: Value, sign: impl FnOnce(&[u8]) -> Vec<u8>) -> String {
    let h = base64url_encode(header.to_string().as_bytes());
    let p = base64url_encode(payload.to_string().as_bytes());
    let sig = base64url_encode(&sign(format!("{h}.{p}").as_bytes()));
    format!("{h}.{p}.{sig}")
}

fn make_es256_pair(kid: &str) -> (Value, P256SigningKey) {
    let sk = P256SigningKey::random(&mut OsRng);
    let pk = sk.verifying_key().to_encoded_point(false);
    let jwk = json!({
        "kty": "EC",
        "crv": "P-256",
        "kid": kid,
        "alg": "ES256",
        "use": "sig",
        "x": base64url_encode(pk.x().unwrap()),
        "y": base64url_encode(pk.y().unwrap()),
    });
    (jwk, sk)
}

fn make_rs256_pair(kid: &str) -> (Value, RsaSigningKey<Sha256>) {
    let priv_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let pub_key = priv_key.to_public_key();
    let jwk = json!({
        "kty": "RSA",
        "kid": kid,
        "alg": "RS256",
        "use": "sig",
        "n": base64url_encode(&pub_key.n().to_bytes_be()),
        "e": base64url_encode(&pub_key.e().to_bytes_be()),
    });
    (jwk, RsaSigningKey::<Sha256>::new(priv_key))
}

fn make_mldsa44_pair(kid: &str) -> (Value, fips204::ml_dsa_44::PrivateKey) {
    let (pk, sk) = fips204::ml_dsa_44::KG::try_keygen().unwrap();
    let jwk = json!({
        "kty": "AKP",
        "kid": kid,
        "alg": "ML-DSA-44",
        "use": "sig",
        "pub": base64url_encode(&pk.into_bytes()),
    });
    (jwk, sk)
}

fn make_mldsa65_pair(kid: &str) -> (Value, fips204::ml_dsa_65::PrivateKey) {
    let (pk, sk) = fips204::ml_dsa_65::KG::try_keygen().unwrap();
    let jwk = json!({
        "kty": "AKP",
        "kid": kid,
        "alg": "ML-DSA-65",
        "use": "sig",
        "pub": base64url_encode(&pk.into_bytes()),
    });
    (jwk, sk)
}

#[tokio::test]
async fn jwks_verifies_es256_rs256_mldsa44_mldsa65_and_rejects_tampering() {
    let (es_jwk, es_sk) = make_es256_pair("kid_es");
    let (rs_jwk, rs_sk) = make_rs256_pair("kid_rs");
    let (pq44_jwk, pq44_sk) = make_mldsa44_pair("kid_pq44");
    let (pq65_jwk, pq65_sk) = make_mldsa65_pair("kid_pq65");

    let jwks_doc = json!({ "keys": [es_jwk, rs_jwk, pq44_jwk, pq65_jwk] });
    let base_url = start_mock_server(move |_req| MockResponse::json(200, jwks_doc.clone())).await;

    let mut opts = JwksVerifierOptions::new(format!(
        "{base_url}/v1/projects/prj_1/.well-known/jwks.json"
    ));
    opts.expected_issuer = Some(format!("{base_url}/v1/projects/prj_1"));
    opts.expected_audience = Some("prj_1".into());
    let verifier = JwksVerifier::new(opts);

    let now = now_sec();
    let claims = json!({
        "iss": format!("{base_url}/v1/projects/prj_1"),
        "sub": "prn_01",
        "aud": "prj_1",
        "iat": now,
        "exp": now + 600,
        "jti": "tok_1",
        "anon": true,
        "sid": "rfs_1",
        "ctx": { "role": "guest" }
    });

    let tokens = vec![
        make_jwt(
            json!({"alg": "ES256", "kid": "kid_es"}),
            claims.clone(),
            |msg| {
                let sig: p256::ecdsa::Signature = es_sk.sign(msg);
                sig.to_bytes().to_vec()
            },
        ),
        make_jwt(
            json!({"alg": "RS256", "kid": "kid_rs"}),
            claims.clone(),
            |msg| rs_sk.sign_with_rng(&mut OsRng, msg).to_vec(),
        ),
        make_jwt(
            json!({"alg": "ML-DSA-44", "kid": "kid_pq44"}),
            claims.clone(),
            |msg| pq44_sk.try_sign(msg, &[]).unwrap().to_vec(),
        ),
        make_jwt(
            json!({"alg": "ML-DSA-65", "kid": "kid_pq65"}),
            claims.clone(),
            |msg| pq65_sk.try_sign(msg, &[]).unwrap().to_vec(),
        ),
    ];

    let verify_opts = VerifyJwtOptions {
        require_anon: true,
        require_exp: true,
        now_sec: None,
    };

    for tok in tokens {
        let peek = peek_unverified_jwt_claims(&tok).unwrap();
        assert_eq!(peek.anon, Some(true));
        assert_eq!(peek.aud, Some(vec!["prj_1".to_string()]));

        let verified: AnonJwtClaims = verifier.verify(&tok, verify_opts).await.unwrap();
        assert_eq!(verified.sub, "prn_01");

        // Tampering payload must fail signature verification
        let parts: Vec<&str> = tok.split('.').collect();
        let mut tampered_claims = claims.clone();
        tampered_claims["sub"] = Value::String("prn_attacker".into());
        let tampered = format!(
            "{}.{}.{}",
            parts[0],
            base64url_encode(tampered_claims.to_string().as_bytes()),
            parts[2]
        );
        let err = verifier
            .verify::<AnonJwtClaims>(&tampered, verify_opts)
            .await
            .unwrap_err();
        assert_eq!(err.code, "invalid_signature");
    }

    // Algorithm confusion (header RS256 against ES256 JWK) rejected with alg_mismatch
    let confused = make_jwt(
        json!({"alg": "RS256", "kid": "kid_es"}),
        claims.clone(),
        |msg| rs_sk.sign_with_rng(&mut OsRng, msg).to_vec(),
    );
    let err = verifier
        .verify::<AnonJwtClaims>(&confused, verify_opts)
        .await
        .unwrap_err();
    assert_eq!(err.code, "alg_mismatch");

    // Disallowed algorithm (none) rejected with disallowed_alg
    let none_tok = make_jwt(json!({"alg": "none", "kid": "kid_es"}), claims, |_| {
        b"sig".to_vec()
    });
    let err = verifier
        .verify::<AnonJwtClaims>(&none_tok, verify_opts)
        .await
        .unwrap_err();
    assert_eq!(err.code, "disallowed_alg");
}

#[tokio::test]
async fn jwks_key_rotation_stale_fallback_and_coalescing() {
    let (es_jwk, es_sk) = make_es256_pair("kid_1");
    let (pq_jwk, pq_sk) = make_mldsa44_pair("kid_2");

    let mode = Arc::new(Mutex::new("v1".to_string()));
    let fetches = Arc::new(AtomicUsize::new(0));

    let mode_srv = Arc::clone(&mode);
    let fetches_srv = Arc::clone(&fetches);
    let es_jwk_srv = es_jwk.clone();
    let pq_jwk_srv = pq_jwk.clone();

    let base_url = start_mock_server(move |_req| {
        fetches_srv.fetch_add(1, Ordering::SeqCst);
        let cur = mode_srv.lock().unwrap().clone();
        match cur.as_str() {
            "down" => MockResponse::json(503, json!({"code": "down"})),
            "v2" => MockResponse::json(200, json!({"keys": [es_jwk_srv, pq_jwk_srv]})),
            _ => MockResponse::json(200, json!({"keys": [es_jwk_srv]})),
        }
    })
    .await;

    let mut opts = JwksVerifierOptions::new(format!(
        "{base_url}/v1/projects/prj_1/.well-known/jwks.json"
    ));
    opts.expected_audience = Some("prj_1".into());
    opts.cache_ttl = Duration::from_millis(60);
    opts.max_stale = Duration::from_secs(60);
    opts.kid_miss_cooldown = Duration::ZERO;
    let verifier = Arc::new(JwksVerifier::new(opts));

    let now = now_sec();
    let claims = json!({
        "iss": "https://anon.mock",
        "sub": "prn_1",
        "aud": "prj_1",
        "iat": now,
        "exp": now + 600,
        "jti": "tok_1",
        "anon": true,
        "sid": "rfs_1",
        "ctx": {}
    });
    let tok1 = make_jwt(
        json!({"alg": "ES256", "kid": "kid_1"}),
        claims.clone(),
        |msg| {
            let sig: p256::ecdsa::Signature = es_sk.sign(msg);
            sig.to_bytes().to_vec()
        },
    );
    let tok2 = make_jwt(json!({"alg": "ML-DSA-44", "kid": "kid_2"}), claims, |msg| {
        pq_sk.try_sign(msg, &[]).unwrap().to_vec()
    });

    // Concurrent calls on cold cache coalesce into one JWKS fetch
    let v1 = Arc::clone(&verifier);
    let v2 = Arc::clone(&verifier);
    let t1 = tok1.clone();
    let t2 = tok1.clone();
    let (r1, r2) = tokio::join!(
        v1.verify::<AnonJwtClaims>(&t1, VerifyJwtOptions::default()),
        v2.verify::<AnonJwtClaims>(&t2, VerifyJwtOptions::default()),
    );
    assert_eq!(r1.unwrap().sub, "prn_1");
    assert_eq!(r2.unwrap().sub, "prn_1");
    assert_eq!(fetches.load(Ordering::SeqCst), 1);

    // Key rotation to ML-DSA-44 triggers refetch on unknown kid_2
    *mode.lock().unwrap() = "v2".into();
    let r3: AnonJwtClaims = verifier
        .verify(&tok2, VerifyJwtOptions::default())
        .await
        .unwrap();
    assert_eq!(r3.sub, "prn_1");
    assert_eq!(fetches.load(Ordering::SeqCst), 2);

    // Upstream 503 outage after TTL expiry serves bounded stale keys AND backs off repeated failures
    *mode.lock().unwrap() = "down".into();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let r4: AnonJwtClaims = verifier
        .verify(&tok2, VerifyJwtOptions::default())
        .await
        .unwrap();
    let r5: AnonJwtClaims = verifier
        .verify(&tok2, VerifyJwtOptions::default())
        .await
        .unwrap();
    assert_eq!(r4.sub, "prn_1");
    assert_eq!(r5.sub, "prn_1");
    assert_eq!(fetches.load(Ordering::SeqCst), 3);
}
