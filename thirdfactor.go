package thirdfactor

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const Version = "0.1.0"

type Client struct {
	APIKey     string
	BaseURL    string
	HTTPClient *http.Client
}

type APIError struct {
	Status    int
	Body      any
	RequestID string
}

func (e *APIError) Error() string {
	if body, ok := e.Body.(map[string]any); ok {
		if detail, ok := body["detail"].(string); ok {
			return detail
		}
		if message, ok := body["error"].(string); ok {
			return message
		}
	}
	return fmt.Sprintf("ThirdFactor API returned HTTP %d", e.Status)
}

func New(apiKey string) (*Client, error) {
	if apiKey == "" {
		return nil, errors.New("api key is required")
	}
	return &Client{APIKey: apiKey, BaseURL: "https://api.thirdfactor.ai", HTTPClient: &http.Client{Timeout: 15 * time.Second}}, nil
}

func (c *Client) Request(ctx context.Context, method, path string, body any, query url.Values, headers http.Header, result any) error {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(encoded)
	}
	endpoint := strings.TrimRight(c.BaseURL, "/") + "/" + strings.TrimLeft(path, "/")
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	req.Header.Set("X-API-Key", c.APIKey)
	req.Header.Set("User-Agent", "thirdfactor-go/"+Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for key, values := range headers {
		for _, value := range values {
			req.Header.Add(key, value)
		}
	}
	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	var decoded any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &decoded); err != nil {
			decoded = string(raw)
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &APIError{Status: resp.StatusCode, Body: decoded, RequestID: resp.Header.Get("X-Request-ID")}
	}
	if result != nil && len(raw) > 0 {
		return json.Unmarshal(raw, result)
	}
	return nil
}

func (c *Client) CreateSession(ctx context.Context, params map[string]any, idempotencyKey string) (map[string]any, error) {
	headers := make(http.Header)
	if idempotencyKey != "" {
		headers.Set("Idempotency-Key", idempotencyKey)
	}
	var out map[string]any
	err := c.Request(ctx, http.MethodPost, "/v3/session/", params, nil, headers, &out)
	return out, err
}

func (c *Client) RetrieveSession(ctx context.Context, id string) (map[string]any, error) {
	var out map[string]any
	err := c.Request(ctx, http.MethodGet, "/v3/session/"+url.PathEscape(id)+"/", nil, nil, nil, &out)
	return out, err
}

func (c *Client) SessionDecision(ctx context.Context, id string) (map[string]any, error) {
	var out map[string]any
	err := c.Request(ctx, http.MethodGet, "/v3/session/"+url.PathEscape(id)+"/decision/", nil, nil, nil, &out)
	return out, err
}

func (c *Client) RetrieveApplication(ctx context.Context, id string) (map[string]any, error) {
	var out map[string]any
	err := c.Request(ctx, http.MethodGet, "/api/v1/applications/"+url.PathEscape(id)+"/", nil, nil, nil, &out)
	return out, err
}

func VerifySignature(rawBody []byte, signature, secret string, tolerance time.Duration, now time.Time) bool {
	parts := map[string]string{}
	for _, part := range strings.Split(signature, ",") {
		pair := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(pair) == 2 {
			parts[pair[0]] = pair[1]
		}
	}
	timestamp, err := strconv.ParseInt(parts["t"], 10, 64)
	if err != nil || parts["v1"] == "" {
		return false
	}
	if tolerance >= 0 {
		delta := now.Sub(time.Unix(timestamp, 0))
		if delta < 0 {
			delta = -delta
		}
		if delta > tolerance {
			return false
		}
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(parts["t"] + "."))
	mac.Write(rawBody)
	supplied, err := hex.DecodeString(parts["v1"])
	return err == nil && hmac.Equal(mac.Sum(nil), supplied)
}

func ConstructEvent(rawBody []byte, signature, secret string, tolerance time.Duration) (map[string]any, error) {
	if !VerifySignature(rawBody, signature, secret, tolerance, time.Now()) {
		return nil, errors.New("invalid or stale ThirdFactor webhook signature")
	}
	var event map[string]any
	if err := json.Unmarshal(rawBody, &event); err != nil {
		return nil, fmt.Errorf("invalid webhook JSON: %w", err)
	}
	return event, nil
}
