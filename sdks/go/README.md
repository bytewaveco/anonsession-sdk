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

### Tell bad tokens from outages

`VerifyRequest` returns `nil` for every failure. Use `VerifyRequestWithError` when you want to alert on outages:

```go
guest, err := anon.VerifyRequestWithError(r.Context(), r)
switch {
case errors.Is(err, context.Canceled):
	return // the client went away
case errors.Is(err, anonsession.ErrJWKSUnavailable):
	log.Printf("anonsession signing keys unavailable: %v", err) // alert on this
	http.Error(w, "Try again", http.StatusServiceUnavailable)
	return
case errors.Is(err, anonsession.ErrInvalidToken):
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
	return
case err != nil: // only from a custom VerifyAlgorithm
	http.Error(w, "Internal error", http.StatusInternalServerError)
	return
case guest == nil: // no Bearer token
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
	return
}
```

### Plug into WorkOS, Clerk, Auth0, or custom auth

Your backend verifies the sign-in with your provider. `Resolve` then gives you one principal ID for guests and signed-in users:

```go
var signedIn *anonsession.AuthenticatedUserInput // nil for guests
if user != nil {
	signedIn = &anonsession.AuthenticatedUserInput{
		Provider:      "workos",
		UserID:        user.ID,
		ExternalID:    user.ExternalID, // optional, skips a lookup. Read the warning below.
		Email:         user.Email,
		EmailVerified: user.EmailVerified,
	}
}
actor, err := anon.Resolve(r, signedIn)
```

> [!WARNING]
> **`ExternalID` must come from an immutable, server-controlled store or claim.** `Resolve` trusts a `prn_...` value as the user's identity without checking it. Use your own database or a provider field that only your backend can write. Never use a user-editable attribute, such as Clerk `unsafeMetadata` or Auth0 `user_metadata`, or anything from the request. A user who can edit it can take over another user's data. If unsure, leave it empty and `Resolve` looks the user up.

## Claim a guest after sign-in

Move the guest's rows in `OnMerge` and return any error, so `Claim` reports it:

```go
anon := anonsession.NewServer(anonsession.ServerOptions{
	ProjectID:     os.Getenv("ANONSESSION_PROJECT_ID"),
	SecretKey:     os.Getenv("ANONSESSION_SECRET_KEY"),
	WebhookSecret: os.Getenv("ANONSESSION_WEBHOOK_SECRET"),
	OnMerge: func(ctx context.Context, ev anonsession.MergeHookEvent) error {
		return db.MigrateOwner(ctx, ev.FromPrincipalID, ev.ToPrincipalID)
	},
})

// In your post-login callback
claim, err := anon.Claim(r.Context(), r.Header, anonsession.ClaimOptions{
	Provider:      "workos",
	UserID:        user.ID,
	Email:         user.Email,
	EmailVerified: user.EmailVerified,
	State:         oauthState, // or ClaimCode / DeferredToken / omit for embedded flow
})
if err != nil {
	// If the claim went through and only OnMerge failed, the webhook below finishes the move.
	return fmt.Errorf("claim guest: %w", err)
}
if claim.ClearCookieHeader != "" {
	w.Header().Add("Set-Cookie", claim.ClearCookieHeader)
}
```

A **promoted** guest keeps its ID, so no rows move. A **merged** guest joined an account that already had one.

If the hook or your process fails after the claim, you can recover in two ways:

- **Handle the webhooks.** This works for every flow. AnonSession sends `principal.promoted` and `principal.merged`, and tries up to 10 times over about 4 hours until you return 2xx.
- **Repeat the claim.** For `ClaimCode` and `DeferredToken`, the same call for the same user replays the outcome (`IdempotentReplay`) and runs the hook again. Do not rely on this for the other flows. A claim revokes the guest's refresh token, so repeating an embedded claim returns 401 `invalid_anon_session`, and a redirect claim can be repeated only for a short time.

The hook and the webhook can both run for one claim, so make `MigrateOwner` idempotent, for example `UPDATE drafts SET owner_id = $2 WHERE owner_id = $1`.

### Confirm claim codes first

Someone could send a person a code for the wrong guest session. Look the code up and ask before you claim. `PreviewHandoff` does not use the code:

```go
preview, err := anon.PreviewHandoff(r.Context(), code)
var apiErr *anonsession.AnonSessionError
if errors.As(err, &apiErr) {
	// 404 claim_code_not_found, 409 expired or already used, 429 too many attempts
	http.Error(w, apiErr.Code, apiErr.Status)
	return
}
// Show the work saved under preview.PrincipalID and the account it will join.
// Call Claim with ClaimCode: code only after the person confirms.
```

Each code allows 20 attempts per minute (burst of 10), counting previews and claims together. All codes share a higher limit per project and server IP. Limit attempts per signed-in user in your app too.

### Bind a code to one person

If you know who should claim the work, start the handoff with their email:

```go
handoff, err := client.StartHandoffWithOptions(ctx, anonsession.StartHandoffOptions{ExpectedEmail: "ada@example.com"})
```

The match ignores case. For claims started this way, pass the signed-in user's `Email` and `EmailVerified` to `Claim`. A missing, unverified or different email returns 403 `email_mismatch` and leaves the code unused.

### Guest tokens outlive the claim

A guest token issued before the claim stays valid until it expires (10 minutes by default). After a promotion, its principal ID is also the account's ID. Check the kind of session, never a matching `PrincipalID`:

```go
if actor == nil || actor.IsAnonymous { // same as actor.Kind != anonsession.SessionKindAuthenticated
	http.Error(w, "Sign in first", http.StatusUnauthorized)
	return
}
```

To block a claimed guest's old token at once, check that `GetPrincipal` still returns `anonsession.PrincipalStatusActive` before guest writes.

## Export your data

`ExportPrincipals` pages through every principal and the provider users linked to it. Use it for backups or to leave AnonSession:

```go
opts := anonsession.ExportPrincipalsOptions{Limit: 500} // State: anonsession.PrincipalExportClaimed
for {
	page, err := anon.ExportPrincipals(ctx, opts)
	if err != nil {
		return err
	}
	for _, p := range page.Principals {
		// p.Identities links provider users to p.ID.
		// p.Context is the JSON context your server attached.
		// p.MergedIntoID is the surviving principal of a merged guest.
		if err := save(p); err != nil {
			return err
		}
	}
	if !page.HasMore || page.NextCursor == nil {
		break
	}
	opts.Cursor = *page.NextCursor
}
```

## Delete a person's data

`DeletePrincipal` permanently deletes a principal with its sessions, claim codes and provider links, plus any guests merged into it. Use it for erasure requests such as GDPR, and delete your own rows too:

```go
if err := anon.DeletePrincipal(ctx, principalID); err != nil {
	return err // 404 principal_not_found if it is already gone
}
```

Access tokens already issued stay valid until they expire. Cached provider lookups on other servers can resolve the user to the deleted principal for up to one minute. That one-minute bound applies only to provider-link cache entries: you must also stop supplying the deleted principal through `AuthenticatedUserInput.ExternalID`, provider metadata, application mappings, or existing authentication claims, because a trusted canonical `ExternalID` bypasses provider lookup.

## Caching options

All are fields of `ServerOptions`. Zero uses the default.

| Field | Default | Controls |
| :--- | :--- | :--- |
| `JWKSCacheTTL` | 5 minutes | How long signing keys are used before a new fetch |
| `JWKSStaleIfError` | 1 hour | Maximum age of cached keys during an outage, counted from the last successful fetch. Keep it above `JWKSCacheTTL`. Negative turns it off |
| `ClockSkew` | 30 seconds | Leeway for token expiry. Negative allows none |
| `ResolveNotFoundCacheTTL` | 5 seconds | How long `Resolve` remembers that a user has no linked guest. Negative turns it off |

Call `anon.RefreshJWKS(ctx)` to load the keys at startup or after a key rotation.

Linked users are remembered for one minute. After that, `Resolve` returns an error if the lookup fails, so it never keeps using an old link.

`Claim` clears the not-found entry on the server that ran it. With several instances, the others can treat the user as unlinked until the TTL passes. Shorten or disable it if you write rows under `actor.PrincipalID` right after a claim.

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
			return db.MarkClaimed(r.Context(), ev.PrincipalID, ev.UserID)
		},
		OnMerged: func(ev *anonsession.PrincipalMergedWebhookEvent) error {
			return db.MigrateOwner(r.Context(), ev.MergedFromPrincipalID, ev.PrincipalID)
		},
		OnExpired: func(ev *anonsession.PrincipalExpiredWebhookEvent) error {
			return db.DeleteExpiredDrafts(r.Context(), ev.PrincipalIDs)
		},
	})
	var sdkErr *anonsession.AnonSessionError
	if errors.As(err, &sdkErr) {
		http.Error(w, "invalid webhook", sdkErr.Status)
		return
	}
	if err != nil {
		// A handler failed. Any non-2xx status makes AnonSession deliver the event again.
		http.Error(w, "try again", http.StatusInternalServerError)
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
