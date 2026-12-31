package anonsession

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// DefaultBaseURL is the default hosted AnonSession API base URL.
const DefaultBaseURL = "https://api.anonsession.com"

// DefaultHTTPTimeout is the default total request timeout applied to SDK-created *http.Client instances.
const DefaultHTTPTimeout = 30 * time.Second

// DefaultDialTimeout is the default TCP dial timeout applied to SDK-created *http.Client instances.
const DefaultDialTimeout = 10 * time.Second

func buildDefaultHTTPClient() *http.Client {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   DefaultDialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{
		Timeout:   DefaultHTTPTimeout,
		Transport: transport,
	}
}

// cloneWithoutCookieJar returns a shallow copy of client with Jar cleared so shared server,
// bearer, or injected HTTP clients can never persist or replay one session's cookies onto another.
func cloneWithoutCookieJar(client *http.Client) *http.Client {
	if client == nil {
		return buildDefaultHTTPClient()
	}
	cp := *client
	cp.Jar = nil
	return &cp
}

// parseRefreshCookieFromSetCookie extracts any Set-Cookie update strictly for the as_refresh cookie.
// Unrelated cookies are ignored. Returns (value, true) when Set-Cookie sets or clears as_refresh
// (with value == "" when cleared via empty value, Max-Age<=0, or past Expires), or ("", false)
// when no as_refresh Set-Cookie header was present.
func parseRefreshCookieFromSetCookie(headers http.Header) (string, bool) {
	if headers == nil {
		return "", false
	}
	resp := &http.Response{Header: headers}
	var value string
	var present bool
	now := time.Now()
	for _, cookie := range resp.Cookies() {
		if cookie.Name != "as_refresh" {
			continue
		}
		present = true
		if cookie.Value == "" || cookie.MaxAge < 0 || (!cookie.Expires.IsZero() && !cookie.Expires.After(now)) {
			value = ""
		} else {
			value = cookie.Value
		}
	}
	return value, present
}

// AnonHttpClient is the authenticated HTTP client used internally by AnonSessionClient and AnonSessionServer.
type AnonHttpClient struct {
	// BaseURL is the normalized API base URL without a trailing slash.
	BaseURL string

	apiKey string
	client *http.Client
}

// NewHttpClient creates an authenticated AnonHttpClient.
// If httpClient is nil, a default client with finite timeouts is created.
// The underlying *http.Client is always cloned with Jar cleared so caller-supplied HTTP clients
// never share or mutate cookie jars; cookie-mode as_refresh state is managed explicitly by AnonSessionClient.
func NewHttpClient(baseURL, apiKey string, httpClient *http.Client, persistCookies bool) *AnonHttpClient {
	_ = persistCookies
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	baseURL = strings.TrimRight(baseURL, "/")

	return &AnonHttpClient{
		BaseURL: baseURL,
		apiKey:  apiKey,
		client:  cloneWithoutCookieJar(httpClient),
	}
}

// RawClient returns the underlying *http.Client.
func (c *AnonHttpClient) RawClient() *http.Client {
	return c.client
}

// Request sends an authenticated JSON HTTP request and decodes the response body into out (if non-nil).
// Returns the HTTP response headers or an *AnonSessionError on network, status, or decode failure.
func (c *AnonHttpClient) Request(
	ctx context.Context,
	method string,
	path string,
	body any,
	out any,
	extraHeaders http.Header,
) (http.Header, error) {
	var bodyReader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, NewError(400, "invalid_request", fmt.Sprintf("Failed to marshal JSON body: %v", err))
		}
		bodyReader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bodyReader)
	if err != nil {
		return nil, NewError(400, "invalid_request", fmt.Sprintf("Failed to build request: %v", err))
	}

	for k, vals := range extraHeaders {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	res, err := c.client.Do(req)
	if err != nil {
		return nil, NewError(503, "network_error", fmt.Sprintf("AnonSession HTTP request failed: %v", err))
	}
	defer res.Body.Close()

	raw, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, NewError(502, "invalid_response", fmt.Sprintf("Failed to read response body: %v", err))
	}

	if res.StatusCode < 200 || res.StatusCode >= 300 {
		code, message := readErrorDetails(raw, res.StatusCode)
		return res.Header, NewError(res.StatusCode, code, message)
	}

	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return res.Header, NewError(502, "invalid_response", fmt.Sprintf("Failed to decode JSON response: %v", err))
		}
	}

	return res.Header, nil
}

func readErrorDetails(raw []byte, status int) (string, string) {
	type nestedErr struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	type envelope struct {
		Error   *nestedErr `json:"error"`
		Code    string     `json:"code"`
		Message string     `json:"message"`
	}

	var env envelope
	if len(raw) > 0 && json.Unmarshal(raw, &env) == nil {
		code := env.Code
		msg := env.Message
		if env.Error != nil {
			if env.Error.Code != "" {
				code = env.Error.Code
			}
			if env.Error.Message != "" {
				msg = env.Error.Message
			}
		}
		if code == "" {
			code = fmt.Sprintf("http_%d", status)
		}
		if msg == "" {
			if len(raw) > 0 {
				msg = string(raw)
			} else {
				msg = fmt.Sprintf("Request failed with status %d", status)
			}
		}
		return code, msg
	}

	msg := string(raw)
	if msg == "" {
		msg = fmt.Sprintf("Request failed with status %d", status)
	}
	return fmt.Sprintf("http_%d", status), msg
}

// ExtractCookieFromHeaders extracts a named cookie value from incoming HTTP request headers.
// If name is empty, it defaults to "as_refresh".
func ExtractCookieFromHeaders(headers http.Header, name string) string {
	if headers == nil {
		return ""
	}
	if name == "" {
		name = "as_refresh"
	}
	prefix := name + "="
	for _, raw := range headers.Values("Cookie") {
		for _, part := range strings.Split(raw, ";") {
			trimmed := strings.TrimSpace(part)
			if strings.HasPrefix(trimmed, prefix) {
				return trimmed[len(prefix):]
			}
		}
	}
	return ""
}

// ExtractCookieFromRequest extracts a named cookie value from an incoming *http.Request.
// If name is empty, it defaults to "as_refresh".
func ExtractCookieFromRequest(req *http.Request, name string) string {
	if req == nil {
		return ""
	}
	return ExtractCookieFromHeaders(req.Header, name)
}

// ExtractBearerFromHeaders extracts a Bearer token from the Authorization header of incoming headers.
func ExtractBearerFromHeaders(headers http.Header) string {
	if headers == nil {
		return ""
	}
	auth := strings.TrimSpace(headers.Get("Authorization"))
	if len(auth) <= 7 {
		return ""
	}
	if !strings.EqualFold(auth[:6], "bearer") {
		return ""
	}
	rest := auth[6:]
	if rest[0] != ' ' && rest[0] != '\t' {
		return ""
	}
	return strings.TrimSpace(rest)
}

// ExtractBearerFromRequest extracts a Bearer token from the Authorization header of an incoming *http.Request.
func ExtractBearerFromRequest(req *http.Request) string {
	if req == nil {
		return ""
	}
	return ExtractBearerFromHeaders(req.Header)
}
