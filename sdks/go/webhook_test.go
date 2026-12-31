package anonsession_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/bytewaveco/anonsession-sdk/sdks/go"
)

func signTestWebhook(secret string, ts int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(fmt.Sprintf("%d.", ts)))
	mac.Write(body)
	return fmt.Sprintf("t=%d,v1=%s", ts, hex.EncodeToString(mac.Sum(nil)))
}

func TestWebhookSignatureAndDispatch(t *testing.T) {
	secret := "whsec_test_secret_123"
	now := int64(1_700_000_000)

	promotedBody := []byte(`{
		"principal_id": "prn_1",
		"provider": "workos",
		"provider_user_id": "user_1",
		"context_json": "{\"plan\":\"pro\"}",
		"external_id_synced": true
	}`)
	sig := signTestWebhook(secret, now, promotedBody)

	if !anonsession.VerifyWebhookSignature(anonsession.VerifyWebhookSignatureOptions{
		Secret:       secret,
		Header:       sig,
		RawBody:      promotedBody,
		ToleranceSec: 300,
		NowSec:       now + 10,
	}) {
		t.Fatal("expected valid webhook signature")
	}

	// Tampered body must fail
	if anonsession.VerifyWebhookSignature(anonsession.VerifyWebhookSignatureOptions{
		Secret:       secret,
		Header:       sig,
		RawBody:      []byte(`{"tampered":true}`),
		ToleranceSec: 300,
		NowSec:       now,
	}) {
		t.Fatal("tampered body must fail signature check")
	}

	// Replay outside tolerance must fail
	if anonsession.VerifyWebhookSignature(anonsession.VerifyWebhookSignatureOptions{
		Secret:       secret,
		Header:       sig,
		RawBody:      promotedBody,
		ToleranceSec: 300,
		NowSec:       now + 301,
	}) {
		t.Fatal("expired webhook timestamp must fail replay check")
	}

	// Typed dispatch via HandleWebhook
	headers := http.Header{}
	headers.Set("X-AnonSession-Signature", sig)
	headers.Set("X-AnonSession-Event", string(anonsession.WebhookEventPromoted))
	headers.Set("X-AnonSession-Delivery", "del_1")

	var gotPromoted *anonsession.PrincipalPromotedWebhookEvent
	var gotAny *anonsession.WebhookEvent
	evt, err := anonsession.HandleWebhook(
		headers,
		promotedBody,
		anonsession.VerifyWebhookRequestOptions{Secret: secret, NowSec: now},
		anonsession.WebhookHandlers{
			OnPromoted: func(e *anonsession.PrincipalPromotedWebhookEvent) error {
				gotPromoted = e
				return nil
			},
			OnEvent: func(e *anonsession.WebhookEvent) error {
				gotAny = e
				return nil
			},
		},
	)
	if err != nil {
		t.Fatalf("HandleWebhook failed: %v", err)
	}
	if evt.Type != anonsession.WebhookEventPromoted || gotPromoted == nil || gotAny == nil {
		t.Fatalf("expected promoted and catch-all handlers to fire: evt=%+v promoted=%+v any=%+v", evt, gotPromoted, gotAny)
	}
	if gotPromoted.PrincipalID != "prn_1" || gotPromoted.Provider != "workos" || gotPromoted.Context["plan"] != "pro" {
		t.Fatalf("unexpected promoted payload: %+v", gotPromoted)
	}

	// Expired batch dispatch
	expiredBody := []byte(`{"principal_ids":["prn_a","prn_b"]}`)
	expHeaders := http.Header{}
	expHeaders.Set("X-AnonSession-Signature", signTestWebhook(secret, now, expiredBody))
	expHeaders.Set("X-AnonSession-Event", string(anonsession.WebhookEventExpired))
	expHeaders.Set("X-AnonSession-Delivery", "del_2")
	var gotExpired []string
	_, err = anonsession.HandleWebhook(
		expHeaders,
		expiredBody,
		anonsession.VerifyWebhookRequestOptions{Secret: secret, NowSec: now},
		anonsession.WebhookHandlers{
			OnExpired: func(e *anonsession.PrincipalExpiredWebhookEvent) error {
				gotExpired = e.PrincipalIDs
				return nil
			},
		},
	)
	if err != nil || len(gotExpired) != 2 || gotExpired[0] != "prn_a" {
		t.Fatalf("unexpected expired dispatch: ids=%v err=%v", gotExpired, err)
	}

	// Missing signature returns 401
	_, err = anonsession.VerifyWebhookRequest(http.Header{}, promotedBody, anonsession.VerifyWebhookRequestOptions{
		Secret: secret,
		NowSec: now,
	})
	var apiErr *anonsession.AnonSessionError
	if !errors.As(err, &apiErr) || apiErr.Status != 401 || apiErr.Code != "invalid_webhook_signature" {
		t.Fatalf("expected 401 invalid_webhook_signature, got %v", err)
	}
}
