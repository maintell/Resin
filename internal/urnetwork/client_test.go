package urnetwork

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

func testAPIClient(t *testing.T, handler http.HandlerFunc) (*APIClient, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	c := &APIClient{BaseURL: srv.URL, HTTP: srv.Client(), Signup: srv.Client()}
	return c, srv
}

func TestCreateInstantAccount(t *testing.T) {
	var gotBody map[string]any
	c, _ := testAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/auth/network-create" {
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"network":{"by_jwt":"jwt-value","network_id":"net-1","network_name":"buddy-scan-93"},"seedphrase":"word1 word2 word3"}`))
	})
	acct, err := c.CreateInstantAccount(context.Background())
	if err != nil {
		t.Fatalf("CreateInstantAccount: %v", err)
	}
	if acct.NetworkID != "net-1" || acct.NetworkName != "buddy-scan-93" || acct.ByJWT != "jwt-value" || acct.Seedphrase != "word1 word2 word3" {
		t.Fatalf("unexpected account: %+v", acct)
	}
	if gotBody["terms"] != true {
		t.Fatalf("terms not sent: %v", gotBody)
	}
}

func TestCreateInstantAccountError(t *testing.T) {
	c, _ := testAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"error":{"message":"rate limited"}}`))
	})
	if _, err := c.CreateInstantAccount(context.Background()); err == nil || !strings.Contains(err.Error(), "rate limited") {
		t.Fatalf("expected error with message, got %v", err)
	}
}

func TestSeedphraseLoginAndCreateAPIKey(t *testing.T) {
	c, _ := testAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/login":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["seedphrase"] != "a b c" {
				t.Errorf("unexpected login body: %v", body)
			}
			_, _ = w.Write([]byte(`{"network":{"by_jwt":"new-jwt"}}`))
		case "/account/api-key":
			if r.Header.Get("Authorization") != "Bearer new-jwt" {
				t.Errorf("unexpected auth header: %q", r.Header.Get("Authorization"))
			}
			_, _ = w.Write([]byte(`{"id":"key-1","name":"urproxy-x","api_key":"urn_secret"}`))
		default:
			http.NotFound(w, r)
		}
	})
	jwt, err := c.SeedphraseLogin(context.Background(), "a b c")
	if err != nil || jwt != "new-jwt" {
		t.Fatalf("SeedphraseLogin = %q, %v", jwt, err)
	}
	key, err := c.CreateAPIKey(context.Background(), jwt, "urproxy-x")
	if err != nil || key != "urn_secret" {
		t.Fatalf("CreateAPIKey = %q, %v", key, err)
	}
}

func TestGetBalance(t *testing.T) {
	c, _ := testAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/subscription/balance" || r.Header.Get("Authorization") != "Bearer tok" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"start_balance_byte_count":32212254720,"balance_byte_count":31419968171,"open_transfer_byte_count":189792256,"plan_label":"Free","active_transfer_balances":[{"start_time":"2026-12-17T00:00:00Z","end_time":"2026-12-18T01:00:00Z","start_balance_byte_count":32212254720,"balance_byte_count":31419968171}]}`))
	})
	bal, err := c.GetBalance(context.Background(), "tok")
	if err != nil {
		t.Fatalf("GetBalance: %v", err)
	}
	if bal.BalanceByteCount != 31419968171 || bal.PlanLabel != "Free" || len(bal.ActiveTransferBalances) != 1 || bal.ActiveTransferBalances[0].EndTime != "2026-12-18T01:00:00Z" {
		t.Fatalf("unexpected balance: %+v", bal)
	}
}

func TestFindProviderLocationsAndPickLocation(t *testing.T) {
	c, _ := testAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/network/find-provider-locations" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"locations":[
			{"name":"Tokyo","location_type":"region","country_code":"jp","location_id":"tokyo-id","provider_count":2},
			{"name":"Japan","location_type":"country","country_code":"jp","location_id":"japan-id","provider_count":4}
		]}`))
	})
	locs, err := c.FindProviderLocations(context.Background(), "Japan")
	if err != nil || len(locs) != 2 {
		t.Fatalf("FindProviderLocations = %v, %v", locs, err)
	}
}

func TestCreateProxySuccessAndErrors(t *testing.T) {
	c, _ := testAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/network/auth-client" {
			http.NotFound(w, r)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		pc := body["proxy_config"].(map[string]any)
		ids := pc["initial_device_state"].(map[string]any)["location"].(map[string]any)["connect_location_id"].(map[string]any)
		switch {
		case ids["best_available"] == true:
			_, _ = w.Write([]byte(`{"client_id":"client-1","proxy_config_result":{"client_id":"client-1","https_proxy_url":"https://token.host:7149","http_proxy_url":"http://host:7148","auth_token":"token","proxy_host":"host","https_proxy_port":7149}}`))
		case ids["location_id"] == "rate-limit":
			_, _ = w.Write([]byte(`{"error":{"client_limit_exceeded":true,"upgrade_required":true,"message":"Your plan allows 5 new proxies a minute. Try again in a minute, or upgrade to UR Pro for more."}}`))
		case ids["location_id"] == "active-limit":
			_, _ = w.Write([]byte(`{"error":{"client_limit_exceeded":true,"upgrade_required":true,"message":"Your plan's limit of 1 active proxy is reached. Remove proxies you no longer use at https://ur.io/app/proxies to create another, or upgrade to UR Pro for more."}}`))
		case ids["location_id"] == "invalid":
			_, _ = w.Write([]byte(`{"error":{"message":"Invalid location"}}`))
		default:
			http.Error(w, "unexpected body", 400)
		}
	})
	res, err := c.CreateProxy(context.Background(), "token", "desc", ProxyLocationSpec{BestAvailable: true})
	if err != nil {
		t.Fatalf("CreateProxy: %v", err)
	}
	if res.ClientID != "client-1" || res.HTTPSProxyURL != "https://token.host:7149" || res.HTTPSProxyPort != 7149 {
		t.Fatalf("unexpected result: %+v", res)
	}

	_, err = c.CreateProxy(context.Background(), "token", "desc", ProxyLocationSpec{LocationID: "rate-limit"})
	var pcErr *ProxyCreateError
	if !errors.As(err, &pcErr) || !pcErr.IsRateLimit() || pcErr.IsActiveProxyLimit() {
		t.Fatalf("expected rate limit error, got %v", err)
	}
	_, err = c.CreateProxy(context.Background(), "token", "desc", ProxyLocationSpec{LocationID: "active-limit"})
	if !errors.As(err, &pcErr) || !pcErr.IsActiveProxyLimit() {
		t.Fatalf("expected active limit error, got %v", err)
	}
	_, err = c.CreateProxy(context.Background(), "token", "desc", ProxyLocationSpec{LocationID: "invalid"})
	if !errors.As(err, &pcErr) || pcErr.Message != "Invalid location" {
		t.Fatalf("expected invalid location error, got %v", err)
	}
}

func TestProxyListRemoveAndProviders(t *testing.T) {
	var removed []string
	c, _ := testAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/network/proxies":
			if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer urn_key" {
				t.Errorf("bad list request: %s %q", r.Method, r.Header.Get("Authorization"))
			}
			_, _ = w.Write([]byte(`{"clients":[{"client_id":"c1","description":"desc","proxy_client":{"https_proxy_url":"https://a.h:1"}}]}`))
		case "/network/remove-clients":
			var body struct {
				ClientIDs []string `json:"client_ids"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			removed = body.ClientIDs
			_, _ = w.Write([]byte(`{}`))
		case "/network/find-providers2":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["exclude_client_ids"] == nil {
				t.Errorf("expected exclude_client_ids in body: %v", body)
			}
			_, _ = w.Write([]byte(`{"providers":[{"client_id":"p1","tier":1,"estimated_bytes_per_second":100,"location":{"country":"Japan","city":"Tokyo"}}]}`))
		default:
			http.NotFound(w, r)
		}
	})
	proxies, err := c.ListProxies(context.Background(), "urn_key")
	if err != nil || len(proxies) != 1 || proxies[0].ProxyClient.HTTPSProxyURL != "https://a.h:1" {
		t.Fatalf("ListProxies = %+v, %v", proxies, err)
	}
	if err := c.RemoveClients(context.Background(), "urn_key", []string{"c1"}); err != nil {
		t.Fatalf("RemoveClients: %v", err)
	}
	if len(removed) != 1 || removed[0] != "c1" {
		t.Fatalf("removed = %v", removed)
	}
	provs, err := c.FindProviders2(context.Background(), "urn_key", "loc-1", []string{"p0"})
	if err != nil || len(provs) != 1 || provs[0].ClientID != "p1" {
		t.Fatalf("FindProviders2 = %+v, %v", provs, err)
	}
}

func TestAPIErrorParsing(t *testing.T) {
	c, _ := testAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"slow down"}}`))
	})
	err := c.do(context.Background(), c.HTTP, http.MethodGet, "/x", "", nil, nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected APIError, got %v", err)
	}
	if apiErr.StatusCode != 429 || apiErr.Message != "slow down" || apiErr.RetryAfterSeconds != 7 {
		t.Fatalf("unexpected APIError: %+v", apiErr)
	}
	if !IsUnauthorized(&APIError{StatusCode: 401}) || IsUnauthorized(&APIError{StatusCode: 500}) {
		t.Fatal("IsUnauthorized mismatch")
	}
	if RetryAfterSeconds(err) != 7 {
		t.Fatal("RetryAfterSeconds mismatch")
	}
}

func TestTruncateIsRuneSafe(t *testing.T) {
	s := "在 12 次尝试内未找到非 IDC 出口"
	got := truncate(s, 5)
	if !utf8.ValidString(got) {
		t.Fatalf("truncate produced invalid UTF-8: %q", got)
	}
	if got != "在 12 ..." {
		t.Fatalf("truncate = %q", got)
	}
	if truncate("short", 10) != "short" {
		t.Fatal("short string should be unchanged")
	}
}
