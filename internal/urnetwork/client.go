// Package urnetwork implements the URnetwork (ur.io) Operator API client,
// exit-IP checker and account/proxy lifecycle manager used by Resin.
package urnetwork

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultAPIBase = "https://api.bringyour.com"
	clientVersion  = "1.0.0-ur"
	userAgent      = "Resin-urnetwork/1.0"
)

// APIClient talks to the URnetwork Operator API (api.bringyour.com).
type APIClient struct {
	BaseURL string
	HTTP    *http.Client
	// Signup is used only for account creation so an optional egress proxy
	// can be supplied without routing management calls through it.
	Signup *http.Client

	mu sync.RWMutex
}

func newHTTPClient(proxyURL string, timeout time.Duration) (*http.Client, error) {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       90 * time.Second,
	}
	if proxyURL != "" {
		u, err := url.Parse(proxyURL)
		if err != nil {
			return nil, fmt.Errorf("解析代理地址失败: %w", err)
		}
		if u.Scheme == "" || u.Host == "" {
			return nil, fmt.Errorf("代理地址格式应为 scheme://host:port: %q", proxyURL)
		}
		tr.Proxy = http.ProxyURL(u)
	}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

func NewAPIClient(signupProxy string) (*APIClient, error) {
	httpClient, err := newHTTPClient("", 40*time.Second)
	if err != nil {
		return nil, err
	}
	c := &APIClient{BaseURL: DefaultAPIBase, HTTP: httpClient, Signup: httpClient}
	if signupProxy != "" {
		signupClient, err := newHTTPClient(signupProxy, 40*time.Second)
		if err != nil {
			return nil, fmt.Errorf("signup proxy 无效: %w", err)
		}
		c.Signup = signupClient
	}
	return c, nil
}

// SetSignupProxy replaces the HTTP client used for account creation only.
func (c *APIClient) SetSignupProxy(signupProxy string, timeout time.Duration) error {
	if signupProxy == "" {
		c.mu.Lock()
		c.Signup = c.HTTP
		c.mu.Unlock()
		return nil
	}
	client, err := newHTTPClient(signupProxy, timeout)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.Signup = client
	c.mu.Unlock()
	return nil
}

func (c *APIClient) signupClient() *http.Client {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.Signup != nil {
		return c.Signup
	}
	return c.HTTP
}

// APIError is a non-2xx HTTP response from the Operator API.
type APIError struct {
	StatusCode        int
	Message           string
	Raw               string
	RetryAfterSeconds int
}

func (e *APIError) Error() string {
	msg := e.Message
	if msg == "" {
		msg = e.Raw
	}
	if msg == "" {
		msg = http.StatusText(e.StatusCode)
	}
	if e.StatusCode != 0 {
		msg = fmt.Sprintf("HTTP %d: %s", e.StatusCode, msg)
	}
	if e.RetryAfterSeconds > 0 {
		msg = fmt.Sprintf("%s (retry after %ds)", msg, e.RetryAfterSeconds)
	}
	return msg
}

// IsUnauthorized reports whether err is a 401/403 Operator API response.
func IsUnauthorized(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden)
}

// RetryAfterSeconds returns the Retry-After hint on err, or 0.
func RetryAfterSeconds(err error) int {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.RetryAfterSeconds
	}
	return 0
}

func (c *APIClient) do(
	ctx context.Context,
	client *http.Client,
	method, path, token string,
	body any,
	out any,
) error {
	if client == nil {
		client = c.HTTP
	}
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("编码请求体失败: %w", err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("X-Client-Version", clientVersion)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return fmt.Errorf("读取响应失败: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{
			StatusCode: resp.StatusCode,
			Message:    extractErrorMessage(raw),
			Raw:        truncate(strings.TrimSpace(string(raw)), 500),
		}
		if ra := parseRetryAfter(resp.Header.Get("Retry-After")); ra > 0 {
			apiErr.RetryAfterSeconds = ra
		}
		return apiErr
	}

	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("解析 %s %s 响应失败: %w (body: %s)", method, path, err, truncate(string(raw), 300))
		}
	}
	return nil
}

func extractErrorMessage(raw []byte) string {
	var envelope struct {
		Error   json.RawMessage `json:"error"`
		Message string          `json:"message"`
	}
	if json.Unmarshal(raw, &envelope) == nil {
		if len(envelope.Error) > 0 {
			var nested struct {
				Message string `json:"message"`
			}
			if json.Unmarshal(envelope.Error, &nested) == nil && nested.Message != "" {
				return nested.Message
			}
			var s string
			if json.Unmarshal(envelope.Error, &s) == nil && s != "" {
				return s
			}
		}
		if envelope.Message != "" {
			return envelope.Message
		}
	}
	return truncate(strings.TrimSpace(string(raw)), 500)
}

func parseRetryAfter(v string) int {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return n
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := int(time.Until(t).Seconds()); d > 0 {
			return d
		}
	}
	return 0
}

// Truncate cuts s to at most max runes and appends an ellipsis when shortened.
func Truncate(s string, max int) string {
	return truncate(s, max)
}

func truncate(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "..."
}

// ---- Auth / account ----

type networkCreateError struct {
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
}

// InstantAccount is the result of POST /auth/network-create with no identity
// (URnetwork's official email-free Instant Account).
type InstantAccount struct {
	NetworkID   string
	NetworkName string
	Seedphrase  string
	ByJWT       string
	CreatedAt   time.Time
}

type networkCreateResponse struct {
	Network *struct {
		ByJWT       string `json:"by_jwt"`
		NetworkID   string `json:"network_id"`
		NetworkName string `json:"network_name"`
	} `json:"network"`
	Seedphrase string              `json:"seedphrase"`
	Error      *networkCreateError `json:"error"`
}

// CreateInstantAccount creates an email-free seedphrase account through the
// public /auth/network-create route.
func (c *APIClient) CreateInstantAccount(ctx context.Context) (*InstantAccount, error) {
	body := map[string]any{
		"terms":           true,
		"time_zone":       "Asia/Shanghai",
		"locales":         []string{"zh-CN"},
		"product_updates": false,
		"result_errors":   true,
	}
	var out networkCreateResponse
	if err := c.do(ctx, c.signupClient(), http.MethodPost, "/auth/network-create", "", body, &out); err != nil {
		return nil, err
	}
	if out.Error != nil && out.Error.Message != "" {
		return nil, fmt.Errorf("创建账号被拒绝: %s", out.Error.Message)
	}
	if out.Network == nil || out.Network.ByJWT == "" || out.Network.NetworkID == "" || out.Seedphrase == "" {
		return nil, errors.New("创建账号响应缺少 network.by_jwt / network_id / seedphrase")
	}
	return &InstantAccount{
		NetworkID:   out.Network.NetworkID,
		NetworkName: out.Network.NetworkName,
		Seedphrase:  out.Seedphrase,
		ByJWT:       out.Network.ByJWT,
		CreatedAt:   time.Now().UTC(),
	}, nil
}

type seedphraseLoginResponse struct {
	Network *struct {
		ByJWT string `json:"by_jwt"`
	} `json:"network"`
	Error *networkCreateError `json:"error"`
}

func (c *APIClient) SeedphraseLogin(ctx context.Context, seedphrase string) (string, error) {
	body := map[string]any{
		"seedphrase":    seedphrase,
		"result_errors": true,
	}
	var out seedphraseLoginResponse
	if err := c.do(ctx, c.HTTP, http.MethodPost, "/auth/login", "", body, &out); err != nil {
		return "", err
	}
	if out.Error != nil && out.Error.Message != "" {
		return "", fmt.Errorf("恢复短语登录被拒绝: %s", out.Error.Message)
	}
	if out.Network == nil || out.Network.ByJWT == "" {
		return "", errors.New("恢复短语登录响应缺少 network.by_jwt")
	}
	return out.Network.ByJWT, nil
}

type apiKeyResponse struct {
	ID     string `json:"id"`
	APIKey string `json:"api_key"`
	Name   string `json:"name"`
	Error  *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func (c *APIClient) CreateAPIKey(ctx context.Context, networkToken, name string) (string, error) {
	var out apiKeyResponse
	if err := c.do(ctx, c.HTTP, http.MethodPost, "/account/api-key", networkToken, map[string]string{"name": name}, &out); err != nil {
		return "", err
	}
	if out.Error != nil && out.Error.Message != "" {
		return "", errors.New(out.Error.Message)
	}
	if out.APIKey == "" {
		return "", errors.New("创建 API Key 响应缺少 api_key")
	}
	return out.APIKey, nil
}

// ---- Balance / quota ----

type BalanceTransfer struct {
	StartTime             string `json:"start_time"`
	EndTime               string `json:"end_time"`
	StartBalanceByteCount int64  `json:"start_balance_byte_count"`
	BalanceByteCount      int64  `json:"balance_byte_count"`
}

type BalanceInfo struct {
	StartBalanceByteCount  int64             `json:"start_balance_byte_count"`
	BalanceByteCount       int64             `json:"balance_byte_count"`
	OpenTransferByteCount  int64             `json:"open_transfer_byte_count"`
	PlanLabel              string            `json:"plan_label"`
	UpdateTime             string            `json:"update_time"`
	ActiveTransferBalances []BalanceTransfer `json:"active_transfer_balances"`
}

func (c *APIClient) GetBalance(ctx context.Context, token string) (*BalanceInfo, error) {
	var out BalanceInfo
	if err := c.do(ctx, c.HTTP, http.MethodGet, "/subscription/balance", token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ---- Locations ----

type ProviderLocation struct {
	LocationID    string `json:"location_id"`
	Name          string `json:"name"`
	LocationType  string `json:"location_type"`
	CountryCode   string `json:"country_code"`
	Country       string `json:"country,omitempty"`
	Region        string `json:"region,omitempty"`
	City          string `json:"city,omitempty"`
	ProviderCount int    `json:"provider_count"`
}

func (c *APIClient) FindProviderLocations(ctx context.Context, query string) ([]ProviderLocation, error) {
	var out struct {
		Locations []ProviderLocation `json:"locations"`
	}
	if err := c.do(ctx, c.HTTP, http.MethodPost, "/network/find-provider-locations", "", map[string]string{"query": query}, &out); err != nil {
		return nil, err
	}
	return out.Locations, nil
}

type ProviderCandidate struct {
	ClientID              string `json:"client_id"`
	EstimatedBytesPerSec  int64  `json:"estimated_bytes_per_second"`
	HasEstimatedBandwidth bool   `json:"has_estimated_bytes_per_second"`
	Tier                  int    `json:"tier"`
	IPFamily              string `json:"ip_family"`
	Location              struct {
		Country     string `json:"country"`
		CountryCode string `json:"country_code"`
		Region      string `json:"region"`
		City        string `json:"city"`
	} `json:"location"`
}

func (c *APIClient) FindProviders2(ctx context.Context, token, locationID string, exclude []string) ([]ProviderCandidate, error) {
	body := map[string]any{
		"specs": []map[string]string{{"location_id": locationID}},
		"count": 200,
	}
	if len(exclude) > 0 {
		body["exclude_client_ids"] = exclude
	}
	var out struct {
		Providers []ProviderCandidate `json:"providers"`
		Error     *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := c.do(ctx, c.HTTP, http.MethodPost, "/network/find-providers2", token, body, &out); err != nil {
		return nil, err
	}
	if out.Error != nil && out.Error.Message != "" {
		return nil, errors.New(out.Error.Message)
	}
	return out.Providers, nil
}

// ---- Proxies ----

type ProxyClientInfo struct {
	ClientID       string `json:"client_id"`
	ProxyID        string `json:"proxy_id"`
	HTTPSProxyURL  string `json:"https_proxy_url"`
	HTTPProxyURL   string `json:"http_proxy_url"`
	SocksProxyURL  string `json:"socks_proxy_url"`
	AuthToken      string `json:"auth_token"`
	ProxyHost      string `json:"proxy_host"`
	HTTPSProxyPort int    `json:"https_proxy_port"`
	HTTPProxyPort  int    `json:"http_proxy_port"`
	SocksProxyPort int    `json:"socks_proxy_port"`
}

type NetworkProxy struct {
	ClientID    string           `json:"client_id"`
	Description string           `json:"description"`
	DeviceName  string           `json:"device_name"`
	ProxyClient *ProxyClientInfo `json:"proxy_client"`
}

func (c *APIClient) ListProxies(ctx context.Context, token string) ([]NetworkProxy, error) {
	var out struct {
		Clients []NetworkProxy `json:"clients"`
		Error   *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := c.do(ctx, c.HTTP, http.MethodGet, "/network/proxies", token, nil, &out); err != nil {
		return nil, err
	}
	if out.Error != nil && out.Error.Message != "" {
		return nil, errors.New(out.Error.Message)
	}
	return out.Clients, nil
}

func (c *APIClient) RemoveClients(ctx context.Context, token string, clientIDs []string) error {
	if len(clientIDs) == 0 {
		return nil
	}
	var out struct {
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := c.do(ctx, c.HTTP, http.MethodPost, "/network/remove-clients", token, map[string]any{"client_ids": clientIDs}, &out); err != nil {
		return err
	}
	if out.Error != nil && out.Error.Message != "" {
		return errors.New(out.Error.Message)
	}
	return nil
}

type ProxyLocationSpec struct {
	LocationID       string
	ProviderClientID string
	BestAvailable    bool
}

type ProxyCreateError struct {
	ClientLimitExceeded bool   `json:"client_limit_exceeded"`
	UpgradeRequired     bool   `json:"upgrade_required"`
	NoUniqueSupply      bool   `json:"no_unique_supply"`
	NoResidentialSupply bool   `json:"no_residential_supply"`
	Message             string `json:"message"`
}

func (e *ProxyCreateError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return "创建代理被拒绝"
}

func (e *ProxyCreateError) hasContent() bool {
	return e.Message != "" || e.ClientLimitExceeded || e.UpgradeRequired ||
		e.NoUniqueSupply || e.NoResidentialSupply
}

func (e *ProxyCreateError) IsRateLimit() bool {
	m := strings.ToLower(e.Message)
	return strings.Contains(m, "new proxies a minute") || strings.Contains(m, "rate limit")
}

func (e *ProxyCreateError) IsActiveProxyLimit() bool {
	m := strings.ToLower(e.Message)
	return strings.Contains(m, "active proxy is reached") ||
		(strings.Contains(m, "active proxy") && strings.Contains(m, "limit"))
}

type CreateProxyResult struct {
	ClientID       string
	HTTPSProxyURL  string
	HTTPProxyURL   string
	ProxyHost      string
	HTTPSProxyPort int
	AuthToken      string
}

func (c *APIClient) CreateProxy(
	ctx context.Context,
	token, description string,
	loc ProxyLocationSpec,
) (*CreateProxyResult, error) {
	connectLocation := map[string]any{}
	switch {
	case loc.ProviderClientID != "":
		connectLocation["client_id"] = loc.ProviderClientID
	case loc.LocationID != "":
		connectLocation["location_id"] = loc.LocationID
	default:
		connectLocation["best_available"] = true
	}
	body := map[string]any{
		"description": description,
		"proxy_config": map[string]any{
			"initial_device_state": map[string]any{
				"location": map[string]any{
					"connect_location_id": connectLocation,
				},
			},
		},
	}
	var out struct {
		ClientID          string `json:"client_id"`
		ProxyConfigResult *struct {
			ClientID       string `json:"client_id"`
			HTTPSProxyURL  string `json:"https_proxy_url"`
			HTTPProxyURL   string `json:"http_proxy_url"`
			AuthToken      string `json:"auth_token"`
			ProxyHost      string `json:"proxy_host"`
			HTTPSProxyPort int    `json:"https_proxy_port"`
		} `json:"proxy_config_result"`
		Error *ProxyCreateError `json:"error"`
	}
	if err := c.do(ctx, c.HTTP, http.MethodPost, "/network/auth-client", token, body, &out); err != nil {
		return nil, err
	}
	if out.Error != nil && out.Error.hasContent() {
		return nil, out.Error
	}
	if out.ClientID == "" || out.ProxyConfigResult == nil || out.ProxyConfigResult.HTTPSProxyURL == "" {
		return nil, errors.New("创建代理响应缺少 client_id 或 https_proxy_url")
	}
	return &CreateProxyResult{
		ClientID:       out.ClientID,
		HTTPSProxyURL:  out.ProxyConfigResult.HTTPSProxyURL,
		HTTPProxyURL:   out.ProxyConfigResult.HTTPProxyURL,
		ProxyHost:      out.ProxyConfigResult.ProxyHost,
		HTTPSProxyPort: out.ProxyConfigResult.HTTPSProxyPort,
		AuthToken:      out.ProxyConfigResult.AuthToken,
	}, nil
}
