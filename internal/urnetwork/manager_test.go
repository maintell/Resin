package urnetwork

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Resinat/Resin/internal/model"
	"github.com/Resinat/Resin/internal/node"
	"github.com/Resinat/Resin/internal/state"
	"github.com/Resinat/Resin/internal/subscription"
	"github.com/Resinat/Resin/internal/topology"
)

type fakeChecker struct {
	mu sync.Mutex
	fn func(rawURL string) CheckResult
}

func (f *fakeChecker) set(fn func(rawURL string) CheckResult) {
	f.mu.Lock()
	f.fn = fn
	f.mu.Unlock()
}

func (f *fakeChecker) CheckProxyURL(_ context.Context, rawURL string) CheckResult {
	f.mu.Lock()
	fn := f.fn
	f.mu.Unlock()
	return fn(rawURL)
}

func okCheckResult(ip, org string) CheckResult {
	f := false
	residential := true
	score := 5
	return CheckResult{
		Verified: true,
		Ippure:   &IppureCheck{IP: ip, Organization: org, IsResidential: &residential, FraudScore: &score},
		Observations: []ExitObservation{{
			Probe: "myip", IP: ip, Org: org, ISP: org, Hosting: &f, Verified: true,
		}},
	}
}

func idcCheckResult(ip string) CheckResult {
	tr := true
	return CheckResult{
		IDC:      true,
		Verified: true,
		Reasons:  []string{ip + ": ip-api hosting=true"},
		Observations: []ExitObservation{{
			Probe: "myip", IP: ip, Org: "Some IDC", Hosting: &tr, IDC: true,
			Verified: true, Reasons: []string{"ip-api hosting=true"},
		}},
	}
}

type fakeURServer struct {
	mu sync.Mutex

	nextAccount int
	nextProxy   int
	created     []string
	proxies     map[string]map[string]string // networkID -> clientID -> url
	tokens      map[string]string            // token -> networkID
	seedToNet   map[string]string
	balance     map[string]int64
	quotaStart  map[string]int64
	loginCount  int
	removed     []string
}

func newFakeURServer(t *testing.T) (*fakeURServer, *httptest.Server) {
	t.Helper()
	f := &fakeURServer{
		proxies:    map[string]map[string]string{},
		tokens:     map[string]string{},
		seedToNet:  map[string]string{},
		balance:    map[string]int64{},
		quotaStart: map[string]int64{},
	}
	srv := httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeURServer) networkFromToken(tok string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tokens[tok]
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	return strings.TrimPrefix(h, "Bearer ")
}

func (f *fakeURServer) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/auth/network-create":
		f.mu.Lock()
		f.nextAccount++
		n := f.nextAccount
		netID := fmt.Sprintf("net-%d", n)
		jwt := fmt.Sprintf("jwt-%d", n)
		seed := fmt.Sprintf("seed-%d", n)
		f.tokens[jwt] = netID
		f.seedToNet[seed] = netID
		f.proxies[netID] = map[string]string{}
		f.balance[netID] = 30 << 30
		f.quotaStart[netID] = 30 << 30
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"network": map[string]any{
				"by_jwt":       jwt,
				"network_id":   netID,
				"network_name": fmt.Sprintf("acct-%d", n),
			},
			"seedphrase": seed,
		})
	case r.Method == http.MethodPost && r.URL.Path == "/auth/login":
		var body struct {
			Seedphrase string `json:"seedphrase"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		netID := f.seedToNet[body.Seedphrase]
		f.loginCount++
		jwt := fmt.Sprintf("relogin-jwt-%d", f.loginCount)
		if netID != "" {
			f.tokens[jwt] = netID
		}
		f.mu.Unlock()
		if netID == "" {
			http.Error(w, "bad seedphrase", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"network": map[string]any{"by_jwt": jwt}})
	case r.Method == http.MethodPost && r.URL.Path == "/account/api-key":
		netID := f.networkFromToken(bearer(r))
		if netID == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		key := "urn_key_" + strings.TrimPrefix(netID, "net-")
		f.mu.Lock()
		f.tokens[key] = netID
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "k-" + netID, "name": "resin", "api_key": key})
	case r.Method == http.MethodGet && r.URL.Path == "/subscription/balance":
		netID := f.networkFromToken(bearer(r))
		if netID == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		bal := f.balance[netID]
		start := f.quotaStart[netID]
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"start_balance_byte_count": start,
			"balance_byte_count":       bal,
			"open_transfer_byte_count": int64(0),
			"plan_label":               "Free",
			"update_time":              time.Now().UTC().Format(time.RFC3339),
			"active_transfer_balances": []map[string]any{{
				"start_time":               time.Now().UTC().Format(time.RFC3339),
				"end_time":                 time.Now().UTC().Add(12 * time.Hour).Format(time.RFC3339),
				"start_balance_byte_count": start,
				"balance_byte_count":       bal,
			}},
		})
	case r.Method == http.MethodGet && r.URL.Path == "/network/proxies":
		netID := f.networkFromToken(bearer(r))
		if netID == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		clients := make([]map[string]any, 0, len(f.proxies[netID]))
		for cid, url := range f.proxies[netID] {
			clients = append(clients, map[string]any{
				"client_id": cid,
				"proxy_client": map[string]any{
					"client_id":       cid,
					"https_proxy_url": url,
				},
			})
		}
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"clients": clients})
	case r.Method == http.MethodPost && r.URL.Path == "/network/remove-clients":
		netID := f.networkFromToken(bearer(r))
		if netID == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var body struct {
			ClientIDs []string `json:"client_ids"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		for _, cid := range body.ClientIDs {
			delete(f.proxies[netID], cid)
			f.removed = append(f.removed, cid)
		}
		f.mu.Unlock()
		_, _ = w.Write([]byte(`{}`))
	case r.Method == http.MethodPost && r.URL.Path == "/network/auth-client":
		netID := f.networkFromToken(bearer(r))
		if netID == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		f.nextProxy++
		n := f.nextProxy
		cid := fmt.Sprintf("client-%d", n)
		proxyURL := fmt.Sprintf("https://tok-%d.bringyour.test:7149", n)
		f.created = append(f.created, proxyURL)
		f.proxies[netID][cid] = proxyURL
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id": cid,
			"proxy_config_result": map[string]any{
				"client_id":        cid,
				"https_proxy_url":  proxyURL,
				"http_proxy_url":   "http://edge.test:7148",
				"auth_token":       fmt.Sprintf("token-%d", n),
				"proxy_host":       "edge.test",
				"https_proxy_port": 7149,
			},
		})
	case r.Method == http.MethodPost && r.URL.Path == "/network/find-providers2":
		_ = json.NewEncoder(w).Encode(map[string]any{"providers": []map[string]any{}})
	case r.Method == http.MethodPost && r.URL.Path == "/network/find-provider-locations":
		_ = json.NewEncoder(w).Encode(map[string]any{"locations": []map[string]any{
			{"location_id": "loc-jp", "name": "Japan", "location_type": "country", "country_code": "jp", "provider_count": 4},
		}})
	default:
		http.NotFound(w, r)
	}
}

func setupTestManager(t *testing.T, fake *fakeURServer, srv *httptest.Server, checker ProxyChecker) (*Manager, *topology.SubscriptionManager, *state.StateEngine) {
	t.Helper()
	dir := t.TempDir()
	engine, closer, err := state.PersistenceBootstrap(filepath.Join(dir, "state"), filepath.Join(dir, "cache"))
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	t.Cleanup(func() { _ = closer.Close() })
	subMgr := topology.NewSubscriptionManager()
	pool := topology.NewGlobalNodePool(topology.PoolConfig{
		SubLookup:              subMgr.Lookup,
		MaxConsecutiveFailures: func() int { return 3 },
	})
	mgr, err := NewManager(Deps{Engine: engine, SubMgr: subMgr, Pool: pool})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mgr.client.BaseURL = srv.URL
	mgr.client.HTTP = srv.Client()
	mgr.client.Signup = srv.Client()
	mgr.checkerMu.Lock()
	mgr.checker = checker
	mgr.checkerMu.Unlock()
	t.Cleanup(mgr.Stop)
	return mgr, subMgr, engine
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", msg)
}

func TestManagerCreateAccountRotateAndTestFailure(t *testing.T) {
	fake, srv := newFakeURServer(t)
	checker := &fakeChecker{}
	checker.set(func(rawURL string) CheckResult {
		if strings.Contains(rawURL, "tok-1.") {
			return idcCheckResult("10.0.0.1")
		}
		return okCheckResult("9.8.7.6", "RCN")
	})
	mgr, subMgr, engine := setupTestManager(t, fake, srv, checker)

	// NewManager must have persisted the canonical managed subscription row.
	subs, err := engine.ListSubscriptions()
	if err != nil {
		t.Fatal(err)
	}
	foundManaged := false
	for _, s := range subs {
		if s.ID == ManagedSubscriptionID {
			foundManaged = true
			if s.SourceType != subscription.SourceTypeLocal || s.Enabled != true || s.DefaultRoutingDisabled {
				t.Fatalf("unexpected managed subscription row: %+v", s)
			}
		}
	}
	if !foundManaged {
		t.Fatal("managed subscription row missing")
	}

	res, err := mgr.CreateAccounts(context.Background(), 1)
	if err != nil {
		t.Fatalf("CreateAccounts: %v", err)
	}
	if len(res.Created) != 1 || res.ErrorMessage != "" {
		t.Fatalf("unexpected create result: %+v", res)
	}
	netID := res.Created[0].NetworkID

	waitFor(t, 5*time.Second, func() bool {
		snap, ok := mgr.GetAccountSnapshot(netID)
		return ok && snap.Account.Status == AccountStatusActive && snap.Proxy != nil && snap.Proxy.Status == ProxyStatusActive
	}, "account active with accepted proxy")

	snap, _ := mgr.GetAccountSnapshot(netID)
	if snap.Account.APIKey != "urn_key_1" || snap.Account.ByJWT != "jwt-1" || snap.Account.Seedphrase != "seed-1" {
		t.Fatalf("credentials not stored: %+v", snap.Account)
	}
	if snap.Account.QuotaStartBytes != 30<<30 || snap.Account.QuotaBalanceBytes != 30<<30 || snap.Account.QuotaResetAtNs == 0 || snap.Account.PlanLabel != "Free" {
		t.Fatalf("quota not stored: %+v", snap.Account)
	}
	if snap.Proxy.ClientID != "client-2" {
		t.Fatalf("expected second proxy (first was IDC), got %+v", snap.Proxy)
	}
	if snap.Proxy.NodeHash == "" || len(snap.ExitIPs) != 1 || snap.ExitIPs[0].IP != "9.8.7.6" {
		t.Fatalf("proxy exit/node hash not stored: %+v exit=%+v", snap.Proxy, snap.ExitIPs)
	}
	fake.mu.Lock()
	created := append([]string(nil), fake.created...)
	fake.mu.Unlock()
	if len(created) != 2 || !strings.Contains(created[0], "tok-1.") || !strings.Contains(created[1], "tok-2.") {
		t.Fatalf("unexpected created proxies: %v", created)
	}

	sub := subMgr.Lookup(ManagedSubscriptionID)
	if sub == nil {
		t.Fatal("managed subscription was not registered")
	}
	content := sub.Content()
	if strings.Contains(content, "tok-1.") || !strings.Contains(content, "tok-2.") || !strings.Contains(content, "#UR-acct-1-") {
		t.Fatalf("unexpected subscription content: %q", content)
	}
	// The fragment tag must keep the token-bearing hostname out of node tags.
	parsed, err := subscription.ParseGeneralSubscription([]byte(content))
	if err != nil || len(parsed) != 1 {
		t.Fatalf("parse managed content: parsed=%v err=%v", parsed, err)
	}
	if strings.HasPrefix(parsed[0].Tag, "https-") || strings.Contains(parsed[0].Tag, "tok-") {
		t.Fatalf("node tag leaks token: %q", parsed[0].Tag)
	}
	if parsed[0].Tag != "UR-acct-1-client-2" {
		t.Fatalf("unexpected node tag: %q", parsed[0].Tag)
	}

	// Existing proxy now fails its periodic test: manager should retire it,
	// rotate to a new proxy, and update the managed subscription.
	checker.set(func(rawURL string) CheckResult {
		if strings.Contains(rawURL, "tok-2.") {
			return idcCheckResult("10.0.0.2")
		}
		return okCheckResult("8.8.8.8", "RCN")
	})
	if err := mgr.TriggerAction(netID, "test"); err != nil {
		t.Fatalf("TriggerAction test: %v", err)
	}
	waitFor(t, 5*time.Second, func() bool {
		s, ok := mgr.GetAccountSnapshot(netID)
		return ok && s.Proxy != nil && s.Proxy.ClientID == "client-3" && s.Proxy.Status == ProxyStatusActive
	}, "rotation after failed test")
	waitFor(t, 5*time.Second, func() bool {
		s := subMgr.Lookup(ManagedSubscriptionID)
		return s != nil && strings.Contains(s.Content(), "tok-3.") && !strings.Contains(s.Content(), "tok-2.")
	}, "subscription updated with new proxy")
	snap, _ = mgr.GetAccountSnapshot(netID)
	if snap.Proxy.LastTestError != "" || snap.Account.LastError != "" || snap.Account.Status != AccountStatusActive {
		t.Fatalf("unexpected state after rotation: acct=%+v proxy=%+v", snap.Account, snap.Proxy)
	}
	fake.mu.Lock()
	activeCount := len(fake.proxies[netID])
	fake.mu.Unlock()
	if activeCount != 1 {
		t.Fatalf("expected exactly 1 remote proxy active, got %d", activeCount)
	}

	// Refresh login: seedphrase exchange must update the stored JWT without
	// replacing the valid long-lived API key.
	if err := mgr.TriggerAction(netID, "refresh_login"); err != nil {
		t.Fatalf("refresh_login: %v", err)
	}
	waitFor(t, 5*time.Second, func() bool {
		s, ok := mgr.GetAccountSnapshot(netID)
		return ok && strings.HasPrefix(s.Account.ByJWT, "relogin-jwt-") && s.Account.APIKey == "urn_key_1"
	}, "login refreshed")

	// Quota exhausted: failed test must pause rotation and remove the node
	// from the managed subscription instead of spinning.
	fake.mu.Lock()
	fake.balance[netID] = 0
	fake.mu.Unlock()
	checker.set(func(rawURL string) CheckResult {
		return idcCheckResult("10.0.0.3")
	})
	if err := mgr.TriggerAction(netID, "test"); err != nil {
		t.Fatalf("test with exhausted quota: %v", err)
	}
	waitFor(t, 5*time.Second, func() bool {
		s, ok := mgr.GetAccountSnapshot(netID)
		if !ok || s.Account.Status != AccountStatusQuotaExhausted {
			return false
		}
		sub := subMgr.Lookup(ManagedSubscriptionID)
		return sub != nil && sub.Content() == emptySubscriptionContent()
	}, "quota exhausted pauses proxy and empties subscription")

	// Quota reset: refresh_login refreshes quota, re-tests the proxy and puts
	// it back into the managed subscription.
	fake.mu.Lock()
	fake.balance[netID] = 30 << 30
	fake.mu.Unlock()
	checker.set(func(rawURL string) CheckResult { return okCheckResult("8.8.8.8", "RCN") })
	if err := mgr.TriggerAction(netID, "refresh_login"); err != nil {
		t.Fatalf("refresh_login after quota reset: %v", err)
	}
	waitFor(t, 5*time.Second, func() bool {
		s, ok := mgr.GetAccountSnapshot(netID)
		if !ok || s.Account.Status != AccountStatusActive {
			return false
		}
		sub := subMgr.Lookup(ManagedSubscriptionID)
		return sub != nil && strings.Contains(sub.Content(), "tok-3.")
	}, "quota reset restores account and subscription")
}

func TestManagerCircuitOpenTriggersEarlyRetest(t *testing.T) {
	fake, srv := newFakeURServer(t)
	checker := &fakeChecker{}
	checker.set(func(rawURL string) CheckResult { return okCheckResult("9.8.7.6", "RCN") })
	mgr, subMgr, _ := setupTestManager(t, fake, srv, checker)

	res, err := mgr.CreateAccounts(context.Background(), 1)
	if err != nil || len(res.Created) != 1 {
		t.Fatalf("CreateAccounts: %+v err=%v", res, err)
	}
	netID := res.Created[0].NetworkID
	waitFor(t, 5*time.Second, func() bool {
		s, ok := mgr.GetAccountSnapshot(netID)
		return ok && s.Proxy != nil && s.Proxy.Status == ProxyStatusActive
	}, "account active")

	snap, _ := mgr.GetAccountSnapshot(netID)
	sub := subMgr.Lookup(ManagedSubscriptionID)
	if sub == nil {
		t.Fatal("managed subscription missing")
	}
	parsed, err := subscription.ParseGeneralSubscription([]byte(sub.Content()))
	if err != nil || len(parsed) != 1 {
		t.Fatalf("parse subscription: nodes=%d err=%v", len(parsed), err)
	}
	h := node.HashFromRawOptions(parsed[0].RawOptions)
	if h.Hex() != snap.Proxy.NodeHash {
		t.Fatalf("node hash mismatch: %s vs %s", h.Hex(), snap.Proxy.NodeHash)
	}
	mgr.pool.AddNodeFromSub(h, parsed[0].RawOptions, sub.ID)
	entry, ok := mgr.pool.GetEntry(h)
	if !ok {
		t.Fatal("node missing from pool")
	}
	entry.CircuitOpenSince.Store(time.Now().Add(-time.Minute).UnixNano())

	var calls int64
	checker.set(func(rawURL string) CheckResult {
		atomic.AddInt64(&calls, 1)
		return okCheckResult("9.8.7.6", "RCN")
	})
	// A freshly accepted proxy (last_tested_at ≈ now) must not be rechecked
	// immediately just because its new pool node starts circuit-open.
	mgr.processAccount(context.Background(), netID)
	if atomic.LoadInt64(&calls) != 0 {
		t.Fatal("freshly accepted proxy was rechecked immediately")
	}

	if _, err := mgr.updateProxy(snap.Proxy.ClientID, func(p *model.URNetworkProxy) {
		p.LastTestedAtNs = time.Now().Add(-time.Minute).UnixNano()
	}); err != nil {
		t.Fatalf("update proxy: %v", err)
	}
	mgr.tick()
	waitFor(t, 5*time.Second, func() bool { return atomic.LoadInt64(&calls) > 0 }, "early retest while circuit open")
	waitFor(t, 5*time.Second, func() bool {
		s, ok := mgr.GetAccountSnapshot(netID)
		return ok && s.Proxy != nil && time.Since(time.Unix(0, s.Proxy.LastTestedAtNs)) < time.Minute
	}, "proxy last_tested_at refreshed")
}

func TestSummarizeIppure(t *testing.T) {
	yes := true
	no := false
	score := 12
	got := summarizeIppure(&IppureCheck{IP: "1.2.3.4", ASN: 7922, Organization: "Comcast", IsResidential: &yes, FraudScore: &score})
	for _, want := range []string{"isResidential=true", "ip=1.2.3.4", "asn=7922", "org=Comcast", "fraud_score=12"} {
		if !strings.Contains(got, want) {
			t.Fatalf("summarizeIppure = %q, want %q", got, want)
		}
	}
	if got := summarizeIppure(nil); got != "ippure=无结果" {
		t.Fatalf("summarizeIppure(nil) = %q", got)
	}
	if got := summarizeIppure(&IppureCheck{IsResidential: &no}); !strings.Contains(got, "isResidential=false") {
		t.Fatalf("summarizeIppure(false) = %q", got)
	}
	if got := summarizeIppure(&IppureCheck{}); !strings.Contains(got, "isResidential=缺失") {
		t.Fatalf("summarizeIppure(missing) = %q", got)
	}
}

func TestManagerDeleteAccountRemovesProxyAndSubscription(t *testing.T) {
	fake, srv := newFakeURServer(t)
	checker := &fakeChecker{}
	checker.set(func(rawURL string) CheckResult { return okCheckResult("9.8.7.6", "RCN") })
	mgr, subMgr, _ := setupTestManager(t, fake, srv, checker)

	res, err := mgr.CreateAccounts(context.Background(), 1)
	if err != nil || len(res.Created) != 1 {
		t.Fatalf("CreateAccounts: %+v err=%v", res, err)
	}
	netID := res.Created[0].NetworkID
	waitFor(t, 5*time.Second, func() bool {
		s, ok := mgr.GetAccountSnapshot(netID)
		return ok && s.Proxy != nil && s.Proxy.Status == ProxyStatusActive
	}, "account ready")

	if err := mgr.DeleteAccount(context.Background(), netID); err != nil {
		t.Fatalf("DeleteAccount: %v", err)
	}
	if _, ok := mgr.GetAccountSnapshot(netID); ok {
		t.Fatal("account snapshot still exists after delete")
	}
	if got := subMgr.Lookup(ManagedSubscriptionID); got != nil && got.Content() != emptySubscriptionContent() {
		t.Fatalf("managed subscription not emptied: %q", got.Content())
	}
	fake.mu.Lock()
	remaining := len(fake.proxies[netID])
	fake.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("remote proxy was not removed, remaining=%d", remaining)
	}
}
