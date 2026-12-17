package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Resinat/Resin/internal/config"
	"github.com/Resinat/Resin/internal/node"
	"github.com/Resinat/Resin/internal/service"
	"github.com/Resinat/Resin/internal/state"
	"github.com/Resinat/Resin/internal/topology"
	"github.com/Resinat/Resin/internal/urnetwork"
)

type urAPITestFakeServer struct {
	mu          sync.Mutex
	nextAccount int
	nextProxy   int
	tokens      map[string]string // token -> network id
	proxies     map[string]map[string]struct{}
}

func newURAPITestFakeServer(t *testing.T) (*urAPITestFakeServer, *httptest.Server) {
	t.Helper()
	f := &urAPITestFakeServer{
		tokens:  map[string]string{},
		proxies: map[string]map[string]struct{}{},
	}
	srv := httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *urAPITestFakeServer) tokenNetwork(token string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tokens[token]
}

func (f *urAPITestFakeServer) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	networkID := f.tokenNetwork(bearer)
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/auth/network-create":
		f.mu.Lock()
		f.nextAccount++
		n := f.nextAccount
		netID := fmt.Sprintf("ur-net-%d", n)
		f.tokens[fmt.Sprintf("ur-jwt-secret-%d", n)] = netID
		f.proxies[netID] = map[string]struct{}{}
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"network": map[string]any{
				"by_jwt":       fmt.Sprintf("ur-jwt-secret-%d", n),
				"network_id":   netID,
				"network_name": fmt.Sprintf("acct-%d", n),
			},
			"seedphrase": fmt.Sprintf("ur-seed-secret-%d", n),
		})
	case r.Method == http.MethodPost && r.URL.Path == "/account/api-key":
		if networkID == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		key := "urn_key_secret_" + strings.TrimPrefix(networkID, "ur-net-")
		f.mu.Lock()
		f.tokens[key] = networkID
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "key-" + networkID,
			"name":    "resin",
			"api_key": key,
		})
	case r.Method == http.MethodGet && r.URL.Path == "/subscription/balance":
		if networkID == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		now := time.Now().UTC()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"start_balance_byte_count": int64(30) << 30,
			"balance_byte_count":       int64(29) << 30,
			"open_transfer_byte_count": int64(0),
			"plan_label":               "Free",
			"update_time":              now.Format(time.RFC3339),
			"active_transfer_balances": []map[string]any{{
				"start_time":               now.Format(time.RFC3339),
				"end_time":                 now.Add(12 * time.Hour).Format(time.RFC3339),
				"start_balance_byte_count": int64(30) << 30,
				"balance_byte_count":       int64(30) << 30,
			}},
		})
	case r.Method == http.MethodGet && r.URL.Path == "/network/proxies":
		if networkID == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		clients := make([]map[string]any, 0, len(f.proxies[networkID]))
		for cid := range f.proxies[networkID] {
			clients = append(clients, map[string]any{
				"client_id": cid,
				"proxy_client": map[string]any{
					"client_id":       cid,
					"https_proxy_url": "https://ur-proxy.test:7149",
				},
			})
		}
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"clients": clients})
	case r.Method == http.MethodPost && r.URL.Path == "/network/remove-clients":
		if networkID == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var body struct {
			ClientIDs []string `json:"client_ids"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		for _, cid := range body.ClientIDs {
			delete(f.proxies[networkID], cid)
		}
		f.mu.Unlock()
		_, _ = w.Write([]byte(`{}`))
	case r.Method == http.MethodPost && r.URL.Path == "/network/auth-client":
		if networkID == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		f.nextProxy++
		n := f.nextProxy
		cid := fmt.Sprintf("ur-client-%d", n)
		proxyURL := fmt.Sprintf("https://ur-proxy-secret-%d.bringyour.test:7149", n)
		f.proxies[networkID][cid] = struct{}{}
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id": cid,
			"proxy_config_result": map[string]any{
				"client_id":        cid,
				"https_proxy_url":  proxyURL,
				"http_proxy_url":   "http://ur-proxy.test:7148",
				"auth_token":       fmt.Sprintf("ur-auth-secret-%d", n),
				"proxy_host":       "ur-proxy.test",
				"https_proxy_port": 7149,
			},
		})
	case r.Method == http.MethodPost && r.URL.Path == "/network/find-provider-locations":
		_ = json.NewEncoder(w).Encode(map[string]any{"locations": []map[string]any{
			{
				"location_id":    "loc-jp",
				"name":           "Japan",
				"location_type":  "country",
				"country_code":   "jp",
				"provider_count": 4,
			},
		}})
	case r.Method == http.MethodPost && r.URL.Path == "/network/find-providers2":
		_ = json.NewEncoder(w).Encode(map[string]any{"providers": []map[string]any{}})
	default:
		http.NotFound(w, r)
	}
}

type urAPITestChecker struct{}

func (urAPITestChecker) CheckProxyURL(_ context.Context, _ string) urnetwork.CheckResult {
	hosting := false
	residential := true
	return urnetwork.CheckResult{
		Verified: true,
		Ippure:   &urnetwork.IppureCheck{IP: "203.0.113.9", IsResidential: &residential},
		Observations: []urnetwork.ExitObservation{{
			Probe: "myip", IP: "203.0.113.9", Org: "Residential ISP", Hosting: &hosting, Verified: true,
		}},
	}
}

func newURNetworkAPITestServer(t *testing.T) (*Server, *service.ControlPlaneService, *topology.SubscriptionManager, *topology.GlobalNodePool, *urnetwork.Manager) {
	t.Helper()
	_, fakeSrv := newURAPITestFakeServer(t)

	root := t.TempDir()
	engine, closer, err := state.PersistenceBootstrap(
		filepath.Join(root, "state"),
		filepath.Join(root, "cache"),
	)
	if err != nil {
		t.Fatalf("PersistenceBootstrap: %v", err)
	}
	t.Cleanup(func() { _ = closer.Close() })

	runtimeCfg := &atomic.Pointer[config.RuntimeConfig]{}
	runtimeCfg.Store(config.NewDefaultRuntimeConfig())

	subMgr := topology.NewSubscriptionManager()
	pool := topology.NewGlobalNodePool(topology.PoolConfig{
		SubLookup:              subMgr.Lookup,
		GeoLookup:              func(netip.Addr) string { return "us" },
		MaxLatencyTableEntries: 32,
		MaxConsecutiveFailures: func() int { return 3 },
		LatencyDecayWindow:     func() time.Duration { return 10 * time.Minute },
	})
	scheduler := topology.NewSubscriptionScheduler(topology.SchedulerConfig{
		SubManager: subMgr,
		Pool:       pool,
		Fetcher: func(string) ([]byte, error) {
			return nil, fmt.Errorf("unexpected remote fetch in urnetwork test")
		},
	})
	mgr, err := urnetwork.NewManager(urnetwork.Deps{
		Engine:     engine,
		SubMgr:     subMgr,
		Pool:       pool,
		Scheduler:  scheduler,
		APIBaseURL: fakeSrv.URL,
		Checker:    urAPITestChecker{},
	})
	if err != nil {
		t.Fatalf("urnetwork.NewManager: %v", err)
	}
	mgr.Start()
	t.Cleanup(mgr.Stop)

	cp := &service.ControlPlaneService{
		Engine:     engine,
		Pool:       pool,
		SubMgr:     subMgr,
		Scheduler:  scheduler,
		URMgr:      mgr,
		RuntimeCfg: runtimeCfg,
		EnvCfg: &config.EnvConfig{
			DefaultPlatformStickyTTL:                        30 * time.Minute,
			DefaultPlatformRegexFilters:                     []string{},
			DefaultPlatformRegionFilters:                    []string{},
			DefaultPlatformReverseProxyMissAction:           "TREAT_AS_EMPTY",
			DefaultPlatformReverseProxyEmptyAccountBehavior: "ACCOUNT_HEADER_RULE",
			DefaultPlatformReverseProxyFixedAccountHeader:   "Authorization",
			DefaultPlatformAllocationPolicy:                 "BALANCED",
		},
	}
	systemInfo := service.SystemInfo{
		Version:   "1.0.0-test",
		GitCommit: "abc123",
		BuildTime: "2026-01-01T00:00:00Z",
		StartedAt: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC),
	}
	srv := NewServer(0, testAdminToken, systemInfo, runtimeCfg, cp.EnvCfg, cp, 1<<20, nil, nil)
	return srv, cp, subMgr, pool, mgr
}

func TestURNetworkAPIContract(t *testing.T) {
	srv, _, subMgr, pool, _ := newURNetworkAPITestServer(t)

	// Config: defaults, validation, update.
	rec := doJSONRequest(t, srv, http.MethodGet, "/api/v1/urnetwork/config", nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("get config status = %d", rec.Code)
	}
	var cfg urnetwork.Config
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	if !cfg.Enabled || cfg.TestInterval.Std() != 5*time.Minute || cfg.MaxAttemptsPerRotation != 0 {
		t.Fatalf("unexpected default config: enabled=%t test_interval=%s max_attempts=%d", cfg.Enabled, cfg.TestInterval.Std(), cfg.MaxAttemptsPerRotation)
	}

	invalidCfg := cfg
	invalidCfg.TestInterval = config.Duration(time.Second)
	rec = doJSONRequest(t, srv, http.MethodPut, "/api/v1/urnetwork/config", invalidCfg, true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid config update status = %d, want 400", rec.Code)
	}
	assertErrorCode(t, rec, "INVALID_ARGUMENT")

	updatedCfg := cfg
	updatedCfg.TestInterval = config.Duration(10 * time.Minute)
	rec = doJSONRequest(t, srv, http.MethodPut, "/api/v1/urnetwork/config", updatedCfg, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid config update status = %d, want 200", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
		t.Fatalf("decode updated config: %v", err)
	}
	if cfg.TestInterval.Std() != 10*time.Minute {
		t.Fatalf("updated test_interval = %s, want 10m", cfg.TestInterval.Std())
	}

	// Location search.
	rec = doJSONRequest(t, srv, http.MethodGet, "/api/v1/urnetwork/locations?query=Japan", nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("find locations status = %d", rec.Code)
	}
	var locs []urnetwork.ProviderLocation
	if err := json.Unmarshal(rec.Body.Bytes(), &locs); err != nil {
		t.Fatalf("decode locations: %v", err)
	}
	if len(locs) != 1 || locs[0].LocationID != "loc-jp" {
		t.Fatalf("unexpected locations len=%d", len(locs))
	}

	// Managed subscription is listed and read-only.
	rec = doJSONRequest(t, srv, http.MethodGet, "/api/v1/subscriptions", nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("list subscriptions status = %d", rec.Code)
	}
	var subList struct {
		Items []service.SubscriptionResponse `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &subList); err != nil {
		t.Fatalf("decode subscriptions: %v", err)
	}
	foundManaged := false
	for _, sub := range subList.Items {
		if sub.ID == urnetwork.ManagedSubscriptionID {
			foundManaged = true
			if sub.ManagedBy != "urnetwork" {
				t.Fatalf("managed_by = %q, want urnetwork", sub.ManagedBy)
			}
		}
	}
	if !foundManaged {
		t.Fatal("managed subscription missing from list")
	}
	rec = doJSONRequest(t, srv, http.MethodPatch, "/api/v1/subscriptions/"+urnetwork.ManagedSubscriptionID, map[string]any{"name": "hijack"}, true)
	if rec.Code != http.StatusConflict {
		t.Fatalf("patch managed subscription status = %d, want 409", rec.Code)
	}
	assertErrorCode(t, rec, "CONFLICT")
	rec = doJSONRequest(t, srv, http.MethodDelete, "/api/v1/subscriptions/"+urnetwork.ManagedSubscriptionID, nil, true)
	if rec.Code != http.StatusConflict {
		t.Fatalf("delete managed subscription status = %d, want 409", rec.Code)
	}
	rec = doJSONRequest(t, srv, http.MethodPost, "/api/v1/subscriptions/"+urnetwork.ManagedSubscriptionID+"/actions/cleanup-circuit-open-nodes", nil, true)
	if rec.Code != http.StatusConflict {
		t.Fatalf("cleanup managed subscription status = %d, want 409", rec.Code)
	}

	// Empty accounts and invalid create counts.
	rec = doJSONRequest(t, srv, http.MethodGet, "/api/v1/urnetwork/accounts", nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("list accounts status = %d", rec.Code)
	}
	var accounts []service.URNetworkAccountResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &accounts); err != nil {
		t.Fatalf("decode accounts: %v", err)
	}
	if len(accounts) != 0 {
		t.Fatalf("initial accounts len = %d, want 0", len(accounts))
	}
	for _, badCount := range []int{0, 101} {
		rec = doJSONRequest(t, srv, http.MethodPost, "/api/v1/urnetwork/accounts", map[string]any{"count": badCount}, true)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("create accounts count=%d status = %d, want 400", badCount, rec.Code)
		}
	}

	// Create one Instant Account and wait for the proxy to enter the pool.
	rec = doJSONRequest(t, srv, http.MethodPost, "/api/v1/urnetwork/accounts", map[string]any{"count": 1}, true)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create accounts status = %d, want 201", rec.Code)
	}
	var createResp service.URNetworkCreateAccountsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if len(createResp.Created) != 1 || createResp.Error != "" {
		t.Fatalf("unexpected create result requested=%d created=%d has_error=%t", createResp.Requested, len(createResp.Created), createResp.Error != "")
	}
	networkID := createResp.Created[0].NetworkID
	if networkID == "" || !createResp.Created[0].HasSeedphrase || !createResp.Created[0].HasJWT || !createResp.Created[0].HasAPIKey {
		t.Fatalf("created account missing metadata: id_empty=%t seed=%t jwt=%t api_key=%t",
			networkID == "", createResp.Created[0].HasSeedphrase, createResp.Created[0].HasJWT, createResp.Created[0].HasAPIKey)
	}

	deadline := time.Now().Add(5 * time.Second)
	var active *service.URNetworkAccountResponse
	for time.Now().Before(deadline) {
		rec = doJSONRequest(t, srv, http.MethodGet, "/api/v1/urnetwork/accounts", nil, true)
		if rec.Code != http.StatusOK {
			t.Fatalf("poll accounts status = %d", rec.Code)
		}
		var list []service.URNetworkAccountResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
			t.Fatalf("decode polled accounts: %v", err)
		}
		for i := range list {
			if list[i].NetworkID == networkID && list[i].Proxy != nil &&
				list[i].Proxy.Status == "active" && list[i].Proxy.NodeInPool {
				active = &list[i]
				break
			}
		}
		if active != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if active == nil {
		t.Fatal("account proxy did not become active and enter node pool")
	}
	if active.Status != "active" || active.Proxy.NodeHash == "" || len(active.Proxy.ExitIPs) != 1 {
		t.Fatalf("unexpected active account state: status=%q node_hash_empty=%t exits=%d",
			active.Status, active.Proxy.NodeHash == "", len(active.Proxy.ExitIPs))
	}
	if strings.Contains(rec.Body.String(), "secret") {
		t.Fatal("accounts listing leaked credential material")
	}
	if h, err := node.ParseHex(active.Proxy.NodeHash); err != nil {
		t.Fatal("invalid node hash in response")
	} else if _, ok := pool.GetEntry(h); !ok {
		t.Fatal("active proxy node missing from pool")
	}
	sub := subMgr.Lookup(urnetwork.ManagedSubscriptionID)
	if sub == nil || !strings.Contains(sub.Content(), "ur-proxy-secret-1.bringyour.test") {
		t.Fatal("managed subscription does not contain the active proxy")
	}
	if strings.Contains(sub.Content(), "ur-auth-secret") || strings.Contains(sub.Content(), "UR-") == false {
		t.Fatal("managed subscription tag/content malformed")
	}

	// Credentials endpoint returns secrets on demand with no-store.
	rec = doJSONRequest(t, srv, http.MethodGet, "/api/v1/urnetwork/accounts/"+networkID+"/credentials", nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("credentials status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("credentials Cache-Control = %q, want no-store", got)
	}
	var creds service.URNetworkCredentialsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &creds); err != nil {
		t.Fatalf("decode credentials: %v", err)
	}
	if creds.Seedphrase == "" || creds.ByJWT == "" || creds.APIKey == "" || creds.ProxyURL == "" {
		t.Fatalf("credentials missing fields: seed=%t jwt=%t api_key=%t proxy_url=%t",
			creds.Seedphrase != "", creds.ByJWT != "", creds.APIKey != "", creds.ProxyURL != "")
	}

	// Actions: validation, not found, accepted.
	rec = doJSONRequest(t, srv, http.MethodPost, "/api/v1/urnetwork/accounts/"+networkID+"/actions/explode", nil, true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid action status = %d, want 400", rec.Code)
	}
	assertErrorCode(t, rec, "INVALID_ARGUMENT")
	rec = doJSONRequest(t, srv, http.MethodPost, "/api/v1/urnetwork/accounts/missing-net/actions/rotate", nil, true)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing account action status = %d, want 404", rec.Code)
	}
	assertErrorCode(t, rec, "NOT_FOUND")
	rec = doJSONRequest(t, srv, http.MethodPost, "/api/v1/urnetwork/accounts/"+networkID+"/actions/test", nil, true)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("test action status = %d, want 202", rec.Code)
	}

	// Delete account removes it from the API, pool and managed subscription.
	rec = doJSONRequest(t, srv, http.MethodDelete, "/api/v1/urnetwork/accounts/"+networkID, nil, true)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete account status = %d, want 204", rec.Code)
	}
	rec = doJSONRequest(t, srv, http.MethodGet, "/api/v1/urnetwork/accounts", nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("list accounts after delete status = %d", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &accounts); err != nil {
		t.Fatalf("decode accounts after delete: %v", err)
	}
	if len(accounts) != 0 {
		t.Fatalf("accounts after delete len = %d, want 0", len(accounts))
	}
	if sub := subMgr.Lookup(urnetwork.ManagedSubscriptionID); sub == nil || sub.Content() != `{"outbounds":[]}` {
		t.Fatal("managed subscription was not emptied after account delete")
	}
	if h, err := node.ParseHex(active.Proxy.NodeHash); err == nil {
		if _, ok := pool.GetEntry(h); ok {
			t.Fatal("deleted account node still present in pool")
		}
	}
}
