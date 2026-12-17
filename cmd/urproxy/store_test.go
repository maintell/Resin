package main

import (
	"github.com/Resinat/Resin/internal/urnetwork"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStateSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	outPath := filepath.Join(dir, "proxies.txt")

	st := newState()
	acct := &Account{
		NetworkID: "net-1", NetworkName: "buddy-scan-93",
		Seedphrase: "a b c", ByJWT: "jwt", APIKey: "urn_key",
		CreatedAt: time.Now().UTC().Truncate(time.Second),
		Proxy: &ProvisionedProxy{
			ClientID: "client-1", HTTPSProxyURL: "https://token.host:7149",
			Location: &locationInfo{LocationID: "loc-1", Name: "Japan", LocationType: "country"},
			ExitIPs:  []urnetwork.ExitObservation{{Probe: "myip", IP: "9.8.7.6", Verified: true}},
		},
	}
	st.Accounts = append(st.Accounts, acct)
	if err := SaveState(statePath, st); err != nil {
		t.Fatalf("SaveState: %v", err)
	}
	loaded, err := LoadState(statePath)
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}
	if loaded.Version != stateVersion || len(loaded.Accounts) != 1 {
		t.Fatalf("unexpected loaded state: %+v", loaded)
	}
	got := loaded.Accounts[0]
	if got.NetworkName != "buddy-scan-93" || got.APIKey != "urn_key" || got.Seedphrase != "a b c" {
		t.Fatalf("credentials not preserved: %+v", got)
	}
	if got.Proxy == nil || got.Proxy.HTTPSProxyURL != "https://token.host:7149" || got.Proxy.Location.LocationID != "loc-1" {
		t.Fatalf("proxy not preserved: %+v", got.Proxy)
	}

	if err := WriteProxyList(outPath, loaded); err != nil {
		t.Fatalf("WriteProxyList: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(raw)) != "https://token.host:7149" {
		t.Fatalf("unexpected proxy list: %q", string(raw))
	}

	if loaded.FindAccount("buddy-scan-93") == nil || loaded.FindAccount("net-1") == nil || loaded.FindAccount("nope") != nil {
		t.Fatal("FindAccount mismatch")
	}
}

func TestLoadStateMissingFile(t *testing.T) {
	st, err := LoadState(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil {
		t.Fatalf("LoadState missing: %v", err)
	}
	if st == nil || len(st.Accounts) != 0 {
		t.Fatalf("unexpected state: %+v", st)
	}
}

func TestSummarizeObservationsDeduplicatesIPs(t *testing.T) {
	tr := true
	obs := []urnetwork.ExitObservation{
		{Probe: "myip", IP: "1.2.3.4", Org: "Example ISP", Hosting: &tr},
		{Probe: "ipinfo", IP: "1.2.3.4", Org: "Example ISP", Hosting: &tr},
		{Probe: "ipwhois", IP: "5.6.7.8", Org: "Other ISP"},
	}
	out := summarizeObservations(obs)
	if strings.Count(out, "1.2.3.4") != 1 || !strings.Contains(out, "5.6.7.8") {
		t.Fatalf("unexpected summary: %s", out)
	}
}

func TestProbeFlagsPolicy(t *testing.T) {
	pf := probeFlags{idcKeywords: "foo, Bar ", idcASNs: "64500, AS64501"}
	policy, err := pf.policy()
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	if len(policy.ExtraKeywords) != 2 || policy.ExtraKeywords[1] != "Bar" {
		t.Fatalf("keywords = %v", policy.ExtraKeywords)
	}
	if len(policy.ExtraASNs) != 2 || policy.ExtraASNs[0] != 64500 || policy.ExtraASNs[1] != 64501 {
		t.Fatalf("asns = %v", policy.ExtraASNs)
	}
	pf = probeFlags{idcASNs: "not-a-number"}
	if _, err := pf.policy(); err == nil {
		t.Fatal("expected invalid ASN error")
	}
}
