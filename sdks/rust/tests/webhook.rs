use std::sync::{Arc, Mutex};

use anonsession::{
    handle_webhook, verify_webhook_request, verify_webhook_signature, AnonSessionWebhookEvent,
    VerifyWebhookRequestOptions, VerifyWebhookSignatureOptions, WebhookHandlers,
};
use hmac::{Hmac, Mac};
use http::{HeaderMap, HeaderValue};
use serde_json::json;
use sha2::Sha256;

fn sign_webhook(secret: &str, ts: i64, raw_body: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(format!("{ts}.{raw_body}").as_bytes());
    let sig_hex = hex::encode(mac.finalize().into_bytes());
    format!("t={ts},v1={sig_hex}")
}

#[tokio::test]
async fn webhook_signature_verification_and_dispatch() {
    let secret = "whsec_e2e_secret";
    let ts = 1_767_000_000;
    let merged_body = json!({
        "outcome": "merged",
        "principal_id": "prn_canon",
        "merged_from_principal_id": "prn_guest",
        "provider": "workos",
        "provider_user_id": "user_1",
        "context_json": "{\"orgId\":\"org_1\"}",
        "should_write_external_id": false,
        "idempotent_replay": false
    })
    .to_string();
    let header = sign_webhook(secret, ts, &merged_body);

    let mut sig_opts = VerifyWebhookSignatureOptions::new(secret, &header, merged_body.as_bytes());
    sig_opts.now_sec = Some(ts + 30);
    assert!(verify_webhook_signature(&sig_opts));

    let tampered = format!("{merged_body} ");
    let mut tampered_opts =
        VerifyWebhookSignatureOptions::new(secret, &header, tampered.as_bytes());
    tampered_opts.now_sec = Some(ts + 30);
    assert!(!verify_webhook_signature(&tampered_opts));

    let mut wrong_secret =
        VerifyWebhookSignatureOptions::new("wrong", &header, merged_body.as_bytes());
    wrong_secret.now_sec = Some(ts + 30);
    assert!(!verify_webhook_signature(&wrong_secret));

    let mut expired_opts =
        VerifyWebhookSignatureOptions::new(secret, &header, merged_body.as_bytes());
    expired_opts.now_sec = Some(ts + 500);
    assert!(!verify_webhook_signature(&expired_opts));

    let mut headers = HeaderMap::new();
    headers.insert(
        "x-anonsession-signature",
        HeaderValue::from_str(&header).unwrap(),
    );
    headers.insert(
        "x-anonsession-event",
        HeaderValue::from_static("principal.merged"),
    );
    headers.insert(
        "x-anonsession-delivery",
        HeaderValue::from_static("evt_123"),
    );

    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_clone = Arc::clone(&seen);
    let handlers = WebhookHandlers {
        on_merged: Some(Box::new(move |ev| {
            let from = ev.merged_from_principal_id.clone();
            let seen = Arc::clone(&seen_clone);
            Box::pin(async move {
                seen.lock().unwrap().push(from);
                Ok(())
            })
        })),
        ..Default::default()
    };

    let mut req_opts = VerifyWebhookRequestOptions::new(secret);
    req_opts.now_sec = Some(ts + 30);
    let ev = handle_webhook(&headers, merged_body.as_bytes(), &req_opts, &handlers)
        .await
        .unwrap();

    assert_eq!(ev.event_type(), "principal.merged");
    assert_eq!(ev.delivery_id(), Some("evt_123"));
    assert_eq!(*seen.lock().unwrap(), vec!["prn_guest".to_string()]);

    // Expired event parsing
    let expired_body = json!({ "principal_ids": ["prn_old_1", "prn_old_2"] }).to_string();
    let expired_sig = sign_webhook(secret, ts, &expired_body);
    let mut exp_headers = HeaderMap::new();
    exp_headers.insert(
        "x-anonsession-signature",
        HeaderValue::from_str(&expired_sig).unwrap(),
    );
    exp_headers.insert(
        "x-anonsession-event",
        HeaderValue::from_static("principal.expired"),
    );
    let exp_ev = verify_webhook_request(&exp_headers, expired_body.as_bytes(), &req_opts).unwrap();
    match exp_ev {
        AnonSessionWebhookEvent::Expired(e) => {
            assert_eq!(e.principal_ids, vec!["prn_old_1", "prn_old_2"]);
        }
        other => panic!("unexpected event: {other:?}"),
    }

    // Wrong secret rejected with 401 invalid_webhook_signature
    let mut bad_opts = VerifyWebhookRequestOptions::new("whsec_wrong");
    bad_opts.now_sec = Some(ts + 10);
    let err = verify_webhook_request(&headers, merged_body.as_bytes(), &bad_opts).unwrap_err();
    assert_eq!(err.status, 401);
    assert_eq!(err.code, "invalid_webhook_signature");
}
