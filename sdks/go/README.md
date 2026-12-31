# AnonSession Go SDK

**Non-invasive anonymous sessions and progressive account upgrades for Go backends, CLIs, and AI agents.**
Keep `clerk-sdk-go`, `workos-go`, Auth0, Cognito, Okta, Firebase Admin, `net/http`, Chi, Echo, Gin, or zero auth at all.
Verifies anonymous JWTs locally with zero network hops across `ES256`, `RS256`, and pure-Go Post-Quantum FIPS 204 `ML-DSA-44` / `ML-DSA-65` (zero CGO required).

## Install

Requires Go 1.25+.

```sh
go get github.com/bytewaveco/anonsession-sdk/sdks/go
```

## Server quickstart (`net/http`)

`BaseURL` defaults to `https://api.anonsession.com`.

```go
package main

import (
	"net/http"
	"os"

	anonsession "github.com/bytewaveco/anonsession-sdk/sdks/go"
)

var anon = anonsession.NewServer(anonsession.ServerOptions{
	ProjectID:     os.Getenv("ANONSESSION_PROJECT_ID"),
	SecretKey:     os.Getenv("ANONSESSION_SECRET_KEY"),
	WebhookSecret: os.Getenv("ANONSESSION_WEBHOOK_SECRET"),
})

func voteHandler(w http.ResponseWriter, r *http.Request) {
	// Standalone guest verification (zero network hops after JWKS cache fill)
	guest := anon.VerifyRequest(r)
	if guest == nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	// Stable prn_... owner key for your database rows
	_ = guest.PrincipalID
	w.WriteHeader(http.StatusOK)
}
```

### Plug into WorkOS, Clerk, Auth0, or custom auth

```go
// 1. Resolve one canonical principal ID across anonymous and authenticated traffic
actor, err := anon.Resolve(r, &anonsession.AuthenticatedUserInput{
	Provider:      "workos",
	UserID:        user.ID,
	ExternalID:    user.ExternalID, // skips /resolve when prefixed with prn_
	Email:         user.Email,
	EmailVerified: user.EmailVerified,
})

// 2. Inside your post-login callback or signup route, claim the guest session
claim, err := anon.Claim(r.Context(), r.Header, anonsession.ClaimOptions{
	Provider:      "workos",
	UserID:        user.ID,
	Email:         user.Email,
	EmailVerified: user.EmailVerified,
	State:         oauthState, // or ClaimCode / DeferredToken / omit for embedded flow
})
if err == nil && claim.Outcome == anonsession.ClaimOutcomeMerged {
	_ = db.MigrateOwner(r.Context(), claim.MergedFromPrincipalID, claim.PrincipalID)
}
```

## Client and autonomous agents

```go
client := anonsession.NewClient(anonsession.ClientOptions{
	PublishableKey: os.Getenv("ANONSESSION_PK"),
})

session, err := client.EnsureSession(ctx)
if err != nil {
	return err
}

// Hand off claiming to a human in a browser tab
handoff, err := client.StartHandoff(ctx)
if err != nil {
	return err
}
fmt.Printf("Claim at https://yourapp.com/claim?code=%s\n", handoff.ClaimCode)
outcome, err := client.WaitForHandoff(ctx, *handoff, anonsession.WaitForHandoffOptions{})
```

## Webhooks

Verify signed `X-AnonSession-Signature` webhooks with constant-time HMAC-SHA256:

```go
func webhookHandler(w http.ResponseWriter, r *http.Request) {
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	_, err = anon.HandleWebhook(r.Header, rawBody, anonsession.ServerWebhookOptions{}, anonsession.WebhookHandlers{
		OnPromoted: func(ev *anonsession.PrincipalPromotedWebhookEvent) error {
			return nil
		},
		OnMerged: func(ev *anonsession.PrincipalMergedWebhookEvent) error {
			return db.MigrateOwner(r.Context(), ev.MergedFromPrincipalID, ev.PrincipalID)
		},
		OnExpired: func(ev *anonsession.PrincipalExpiredWebhookEvent) error {
			return db.DeleteExpiredDrafts(r.Context(), ev.PrincipalIDs)
		},
	})
	if err != nil {
		http.Error(w, "invalid webhook", http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusOK)
}
```

## Development

```sh
gofmt -l .
go vet ./...
go test -race -v ./...
```

## License

MIT — see [LICENSE](LICENSE).
