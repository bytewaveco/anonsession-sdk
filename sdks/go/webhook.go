package anonsession

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// VerifyWebhookSignatureOptions holds parameters for VerifyWebhookSignature.
type VerifyWebhookSignatureOptions struct {
	// Secret is the project webhook signing secret (whsec_...).
	Secret string
	// Header is the raw value of the incoming X-AnonSession-Signature header (t=<unix>,v1=<hex>).
	Header string
	// RawBody is the exact raw request body bytes received over the wire before JSON parsing.
	RawBody []byte
	// ToleranceSec is the maximum allowed timestamp drift in seconds (default: 300).
	// Set to a negative value to enforce 0 tolerance if desired via explicit options.
	ToleranceSec int64
	// NowSec overrides the current Unix timestamp in seconds when non-zero (for deterministic tests).
	NowSec int64
}

// VerifyWebhookRequestOptions configures VerifyWebhookRequest and HandleWebhook.
type VerifyWebhookRequestOptions struct {
	// Secret is the project webhook signing secret (whsec_...).
	Secret string
	// ToleranceSec is the maximum allowed timestamp drift in seconds (default: 300).
	ToleranceSec int64
	// NowSec overrides the current Unix timestamp in seconds when non-zero.
	NowSec int64
}

// WebhookHandlers holds optional typed callbacks dispatched by HandleWebhook.
type WebhookHandlers struct {
	// OnPromoted is invoked when a new account adopts a guest principal (principal.promoted).
	OnPromoted func(*PrincipalPromotedWebhookEvent) error
	// OnMerged is invoked when a guest principal merges into an existing account (principal.merged).
	OnMerged func(*PrincipalMergedWebhookEvent) error
	// OnExpired is invoked when unclaimed anonymous principals expire (principal.expired).
	OnExpired func(*PrincipalExpiredWebhookEvent) error
	// OnEvent is a catch-all callback invoked for every verified webhook event after any specific handler.
	OnEvent func(*WebhookEvent) error
}

func parseContextJSON(raw string) JsonObject {
	if raw == "" {
		return JsonObject{}
	}
	var obj JsonObject
	if err := json.Unmarshal([]byte(raw), &obj); err != nil || obj == nil {
		return JsonObject{}
	}
	return obj
}

// VerifyWebhookSignature verifies an X-AnonSession-Signature: t=<unix>,v1=<hex> header using constant-time HMAC-SHA256.
func VerifyWebhookSignature(opts VerifyWebhookSignatureOptions) bool {
	tolerance := opts.ToleranceSec
	if tolerance == 0 {
		tolerance = 300
	}
	now := opts.NowSec
	if now == 0 {
		now = time.Now().Unix()
	}

	var (
		hasTS     bool
		timestamp int64
		sigHex    string
	)
	for _, part := range strings.Split(opts.Header, ",") {
		trimmed := strings.TrimSpace(part)
		if strings.HasPrefix(trimmed, "t=") {
			if parsed, err := strconv.ParseInt(trimmed[2:], 10, 64); err == nil {
				timestamp = parsed
				hasTS = true
			}
		} else if strings.HasPrefix(trimmed, "v1=") {
			sigHex = trimmed[3:]
		}
	}

	if !hasTS || sigHex == "" {
		return false
	}
	if !IsWebhookTimestampValid(timestamp, now, tolerance) {
		return false
	}

	mac := hmac.New(sha256.New, []byte(opts.Secret))
	mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	mac.Write([]byte("."))
	mac.Write(opts.RawBody)
	expectedHex := hex.EncodeToString(mac.Sum(nil))

	return hmac.Equal([]byte(expectedHex), []byte(strings.ToLower(sigHex)))
}

// VerifyWebhookRequest verifies an incoming webhook's signature, headers, and JSON body and returns the typed WebhookEvent.
func VerifyWebhookRequest(headers http.Header, rawBody []byte, opts VerifyWebhookRequestOptions) (*WebhookEvent, error) {
	sig := ""
	eventType := ""
	deliveryID := ""
	if headers != nil {
		sig = headers.Get("X-AnonSession-Signature")
		eventType = headers.Get("X-AnonSession-Event")
		deliveryID = headers.Get("X-AnonSession-Delivery")
	}

	valid := VerifyWebhookSignature(VerifyWebhookSignatureOptions{
		Secret:       opts.Secret,
		Header:       sig,
		RawBody:      rawBody,
		ToleranceSec: opts.ToleranceSec,
		NowSec:       opts.NowSec,
	})
	if !valid {
		return nil, NewError(401, "invalid_webhook_signature", "X-AnonSession-Signature verification failed")
	}

	var parsed map[string]any
	if err := json.Unmarshal(rawBody, &parsed); err != nil || parsed == nil {
		return nil, NewError(400, "invalid_webhook_payload", "Webhook body must be a valid JSON object")
	}

	switch WebhookEventType(eventType) {
	case WebhookEventExpired:
		ids := []string{}
		if rawIDs, ok := parsed["principal_ids"].([]any); ok {
			for _, item := range rawIDs {
				if s, ok := item.(string); ok {
					ids = append(ids, s)
				}
			}
		}
		ev := &PrincipalExpiredWebhookEvent{
			DeliveryID:   deliveryID,
			PrincipalIDs: ids,
		}
		return &WebhookEvent{
			Type:       WebhookEventExpired,
			DeliveryID: deliveryID,
			Expired:    ev,
		}, nil

	case WebhookEventPromoted, WebhookEventMerged:
		principalID, ok1 := parsed["principal_id"].(string)
		provider, ok2 := parsed["provider"].(string)
		providerUserID, ok3 := parsed["provider_user_id"].(string)
		if !ok1 || !ok2 || !ok3 || principalID == "" || provider == "" || providerUserID == "" {
			return nil, NewError(400, "invalid_webhook_payload", fmt.Sprintf("Malformed %s webhook payload", eventType))
		}

		contextJSON, ok := parsed["context_json"].(string)
		if !ok {
			contextJSON = "{}"
		}
		var mergedFrom *string
		if mf, ok := parsed["merged_from_principal_id"].(string); ok && mf != "" {
			mergedFrom = &mf
		}
		shouldWrite, _ := parsed["should_write_external_id"].(bool)
		idempotentReplay, _ := parsed["idempotent_replay"].(bool)

		outcomeKind := ClaimOutcomePromoted
		if WebhookEventType(eventType) == WebhookEventMerged {
			outcomeKind = ClaimOutcomeMerged
		}
		rawOutcome := ClaimOutcome{
			Outcome:               outcomeKind,
			PrincipalID:           principalID,
			MergedFromPrincipalID: mergedFrom,
			Provider:              provider,
			ProviderUserID:        providerUserID,
			ContextJSON:           contextJSON,
			ShouldWriteExternalID: shouldWrite,
			IdempotentReplay:      idempotentReplay,
		}

		if WebhookEventType(eventType) == WebhookEventMerged {
			if mergedFrom == nil {
				return nil, NewError(400, "invalid_webhook_payload", "principal.merged payload missing merged_from_principal_id")
			}
			ev := &PrincipalMergedWebhookEvent{
				DeliveryID:            deliveryID,
				PrincipalID:           principalID,
				MergedFromPrincipalID: *mergedFrom,
				Provider:              provider,
				UserID:                providerUserID,
				Context:               parseContextJSON(contextJSON),
				Raw:                   rawOutcome,
			}
			return &WebhookEvent{
				Type:       WebhookEventMerged,
				DeliveryID: deliveryID,
				Merged:     ev,
			}, nil
		}

		ev := &PrincipalPromotedWebhookEvent{
			DeliveryID:            deliveryID,
			PrincipalID:           principalID,
			Provider:              provider,
			UserID:                providerUserID,
			Context:               parseContextJSON(contextJSON),
			ShouldWriteExternalID: shouldWrite,
			Raw:                   rawOutcome,
		}
		return &WebhookEvent{
			Type:       WebhookEventPromoted,
			DeliveryID: deliveryID,
			Promoted:   ev,
		}, nil

	default:
		label := eventType
		if label == "" {
			label = "(missing)"
		}
		return nil, NewError(400, "unknown_webhook_event", fmt.Sprintf("Unsupported X-AnonSession-Event header: %s", label))
	}
}

// HandleWebhook verifies an incoming webhook request and dispatches it to any configured handlers.
func HandleWebhook(
	headers http.Header,
	rawBody []byte,
	opts VerifyWebhookRequestOptions,
	handlers WebhookHandlers,
) (*WebhookEvent, error) {
	event, err := VerifyWebhookRequest(headers, rawBody, opts)
	if err != nil {
		return nil, err
	}

	switch event.Type {
	case WebhookEventPromoted:
		if handlers.OnPromoted != nil {
			if err := handlers.OnPromoted(event.Promoted); err != nil {
				return nil, err
			}
		}
	case WebhookEventMerged:
		if handlers.OnMerged != nil {
			if err := handlers.OnMerged(event.Merged); err != nil {
				return nil, err
			}
		}
	case WebhookEventExpired:
		if handlers.OnExpired != nil {
			if err := handlers.OnExpired(event.Expired); err != nil {
				return nil, err
			}
		}
	}

	if handlers.OnEvent != nil {
		if err := handlers.OnEvent(event); err != nil {
			return nil, err
		}
	}

	return event, nil
}
