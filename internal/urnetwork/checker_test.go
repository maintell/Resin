package urnetwork

import (
	"context"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func TestParseMyIPInfo(t *testing.T) {
	raw := []byte(`{"info":{"ip":"9.232.97.28","location":{"city":"New York","region":"New York","country":{"code":"us","name":"United States"}},"asn":{"number":6079,"organization":"RCN"}},"connected_to_network":true}`)
	obs, err := parseMyIPInfo(raw)
	if err != nil {
		t.Fatalf("parseMyIPInfo: %v", err)
	}
	if obs.IP != "9.232.97.28" || obs.Org != "RCN" || obs.ASN != "AS6079 RCN" {
		t.Fatalf("unexpected obs: %+v", obs)
	}
	if obs.City != "New York" || obs.Region != "New York" || obs.Country != "us" {
		t.Fatalf("unexpected location: %+v", obs)
	}
}

func TestParseIPInfo(t *testing.T) {
	raw := []byte(`{"ip":"64.204.233.110","city":"Seattle","region":"Washington","country":"US","org":"AS21743 Atlas Networks Corporation"}`)
	obs, err := parseIPInfo(raw)
	if err != nil {
		t.Fatalf("parseIPInfo: %v", err)
	}
	if obs.IP != "64.204.233.110" || obs.Org != "Atlas Networks Corporation" || obs.ASN != "AS21743 Atlas Networks Corporation" {
		t.Fatalf("unexpected obs: %+v", obs)
	}
}

func TestParseIPWhois(t *testing.T) {
	raw := []byte(`{"ip":"40.160.50.63","success":true,"country":"United States","region":"Virginia","city":"Reston","connection":{"asn":16276,"org":"OVH US LLC","isp":"OVH SAS","domain":"ovhcloud.com"}}`)
	obs, err := parseIPWhois(raw)
	if err != nil {
		t.Fatalf("parseIPWhois: %v", err)
	}
	if obs.IP != "40.160.50.63" || obs.Org != "OVH US LLC" || obs.ASN != "AS16276 OVH US LLC" || obs.ISP != "OVH SAS" {
		t.Fatalf("unexpected obs: %+v", obs)
	}
	fail := []byte(`{"success":false,"message":"invalid ip"}`)
	if _, err := parseIPWhois(fail); err == nil {
		t.Fatal("expected error for failed ipwho.is response")
	}
}

const scamalyticsFixture = `<html><body>
<tr><th>Datacenter</th><td><div class="risk stretch unknown">Unknown</div></td></tr>
<tr><th>ISP Name</th><td><a href="/x">3xK Tech GmbH</a></td></tr>
<tr><th>Residential Proxy</th><td><div class="risk yes">Yes</div></td></tr>
<tr><th>Datacenter</th><td><div class="risk yes">Yes</div></td></tr>
</body></html>`

func TestParseScamalyticsHTML(t *testing.T) {
	data, err := parseScamalyticsHTML(scamalyticsFixture)
	if err != nil {
		t.Fatalf("parseScamalyticsHTML: %v", err)
	}
	wantDC := []string{"Unknown", "Yes"}
	if !reflect.DeepEqual(data.Datacenter, wantDC) {
		t.Fatalf("datacenter = %v, want %v", data.Datacenter, wantDC)
	}
	if data.ResidentialProxy != "Yes" || data.ISP != "3xK Tech GmbH" {
		t.Fatalf("unexpected data: %+v", data)
	}
}

func TestParseScamalyticsHTMLRejectsChallengePage(t *testing.T) {
	if _, err := parseScamalyticsHTML(`<html><title>Just a moment...</title></html>`); err == nil {
		t.Fatal("expected error for challenge page without datacenter rows")
	}
}

func TestClassifyExit(t *testing.T) {
	f := false
	tr := true
	cases := []struct {
		name     string
		obs      ExitObservation
		policy   IDCPolicy
		wantIDC  bool
		wantVer  bool
		wantPart string
	}{
		{
			name:    "hosting true",
			obs:     ExitObservation{IP: "1.2.3.4", Hosting: &tr, Org: "Some Telecom"},
			wantIDC: true, wantVer: true, wantPart: "hosting=true",
		},
		{
			name:    "atlas networks is denylisted",
			obs:     ExitObservation{IP: "64.204.233.110", Hosting: &f, Org: "Atlas Networks Corporation", ScamalyticsDatacenter: []string{"Unknown", "No"}},
			wantIDC: true, wantVer: true, wantPart: "atlas networks",
		},
		{
			name:    "ovh by org",
			obs:     ExitObservation{IP: "40.160.50.63", Hosting: &f, Org: "OVH US LLC", ISP: "OVH SAS", ASN: "AS16276 OVH SAS"},
			wantIDC: true, wantVer: true, wantPart: "ovh",
		},
		{
			name:    "3xk tech by scamalytics datacenter",
			obs:     ExitObservation{IP: "209.50.174.163", Hosting: &f, Org: "3xK Tech GmbH", ScamalyticsDatacenter: []string{"Unknown", "Yes"}},
			wantIDC: true, wantVer: true, wantPart: "scamalytics datacenter=yes",
		},
		{
			name:    "residential rcn passes",
			obs:     ExitObservation{IP: "9.232.97.28", Hosting: &f, Org: "RCN", ISP: "RCN", ASN: "AS6079 RCN", ScamalyticsDatacenter: []string{"Unknown"}},
			wantIDC: false, wantVer: true,
		},
		{
			name:    "residential cox passes",
			obs:     ExitObservation{IP: "5.151.247.206", Hosting: &f, Org: "Cox Communications Inc.", ScamalyticsDatacenter: []string{"Unknown"}, ScamalyticsISP: "Cox Communications Inc."},
			wantIDC: false, wantVer: true,
		},
		{
			name:    "asn denylist without keyword",
			obs:     ExitObservation{IP: "1.2.3.4", Hosting: &f, Org: "Totally Normal ISP", ASN: "AS16276"},
			wantIDC: true, wantVer: true, wantPart: "AS16276",
		},
		{
			name:    "no intelligence is unverified",
			obs:     ExitObservation{IP: "1.2.3.4"},
			wantIDC: false, wantVer: false,
		},
		{
			name:    "extra keyword and asn",
			obs:     ExitObservation{IP: "1.2.3.4", Hosting: &f, Org: "Friendly Hosting Co", ASN: "AS64500 Some Org"},
			policy:  IDCPolicy{ExtraKeywords: []string{"friendly hosting"}, ExtraASNs: []int{64500}},
			wantIDC: true, wantVer: true, wantPart: "AS64500",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obs := tc.obs
			idc, reasons, verified := classifyExit(&obs, tc.policy)
			if idc != tc.wantIDC {
				t.Fatalf("idc = %v, want %v (reasons: %v)", idc, tc.wantIDC, reasons)
			}
			if verified != tc.wantVer {
				t.Fatalf("verified = %v, want %v", verified, tc.wantVer)
			}
			if tc.wantPart != "" {
				joined := strings.ToLower(strings.Join(reasons, " | "))
				if !strings.Contains(joined, strings.ToLower(tc.wantPart)) {
					t.Fatalf("reasons %v do not contain %q", reasons, tc.wantPart)
				}
			}
		})
	}
}

func TestCheckResultAcceptable(t *testing.T) {
	residential := true
	score := 19
	baseIppure := func() *IppureCheck {
		score := 19
		return &IppureCheck{IsResidential: &residential, FraudScore: &score}
	}
	ok := CheckResult{
		Observations: []ExitObservation{{IP: "1.2.3.4", Org: "Cox Communications Inc.", ISP: "Cox Communications", Verified: true}},
		Verified:     true,
		Ippure:       baseIppure(),
	}
	if !ok.Acceptable() {
		t.Fatal("expected acceptable result")
	}
	idc := ok
	idc.IDC = true
	if idc.Acceptable() {
		t.Fatal("IDC result must not be acceptable")
	}
	unverified := ok
	unverified.Verified = false
	if unverified.Acceptable() {
		t.Fatal("unverified result must not be acceptable")
	}
	probeErr := ok
	probeErr.ProbeErrors = []string{"ipinfo: timeout"}
	if probeErr.Acceptable() {
		t.Fatal("result with probe errors must not be acceptable")
	}
	missingIppure := ok
	missingIppure.Ippure = nil
	if missingIppure.Acceptable() {
		t.Fatal("result without ippure must not be acceptable")
	}
	nonResidentialValue := false
	nonResidential := ok
	nonResidential.Ippure = &IppureCheck{IsResidential: &nonResidentialValue, FraudScore: &score}
	if nonResidential.Acceptable() {
		t.Fatal("ippure isResidential=false must not be acceptable")
	}
	missingField := ok
	missingField.Ippure = &IppureCheck{FraudScore: &score}
	if missingField.Acceptable() {
		t.Fatal("ippure with missing isResidential must not be acceptable")
	}
	missingFraud := ok
	missingFraud.Ippure = &IppureCheck{IsResidential: &residential}
	if missingFraud.Acceptable() {
		t.Fatal("ippure without fraudScore must not be acceptable")
	}
	fraud20 := 20
	tooRisky := ok
	tooRisky.Ippure = &IppureCheck{IsResidential: &residential, FraudScore: &fraud20}
	if tooRisky.Acceptable() {
		t.Fatal("fraudScore=20 must not be acceptable")
	}
	disallowedISP := ok
	disallowedISP.Observations = []ExitObservation{{IP: "1.2.3.4", Org: "Comcast Cable Communications, LLC", Verified: true}}
	if disallowedISP.Acceptable() {
		t.Fatal("disallowed ISP must not be acceptable")
	}
	missingISP := ok
	missingISP.Observations = []ExitObservation{{IP: "1.2.3.4", Verified: true}}
	missingISP.Ippure.Organization = ""
	if missingISP.Acceptable() {
		t.Fatal("missing ISP must not be acceptable")
	}
	mixedAllowed := ok
	mixedAllowed.Observations = []ExitObservation{
		{IP: "1.2.3.4", Org: "Cox Communications Inc.", Verified: true},
		{IP: "1.2.3.4", ISP: "Windstream Communications LLC", Verified: true},
	}
	if !mixedAllowed.Acceptable() {
		t.Fatal("mixed allowed ISPs should be acceptable")
	}
	for _, isp := range []string{"AT&T Enterprises, LLC", "RCN", "Google Fiber Inc.", "Cox Communications Inc.", "Windstream Communications LLC", "AS22773 Glide Student & Residential Limited", "Glide Student & Residential Limited"} {
		if matchAllowedResidentialISP(isp) == "" {
			t.Fatalf("expected ISP %q to be allowed", isp)
		}
	}
	for _, isp := range []string{"Comcast Cable Communications, LLC", "Amazon.com, Inc.", ""} {
		if matchAllowedResidentialISP(isp) != "" {
			t.Fatalf("expected ISP %q to be rejected", isp)
		}
	}
}

func TestParseIppureInfo(t *testing.T) {
	raw := []byte(`{"ip":"68.164.34.188","asn":402898,"asOrganization":"Internet Utilities NA LLC","fraudScore":86,"isResidential":false,"isBroadcast":false}`)
	info, err := parseIppureInfo(raw)
	if err != nil {
		t.Fatalf("parseIppureInfo: %v", err)
	}
	if info.IP != "68.164.34.188" || info.ASN != 402898 || info.Organization != "Internet Utilities NA LLC" {
		t.Fatalf("unexpected ippure info: %+v", info)
	}
	if info.Residential() {
		t.Fatal("expected isResidential=false")
	}
	if reason := ippureRejectReason(info); !strings.Contains(reason, "isResidential=false") || !strings.Contains(reason, "asn=402898") {
		t.Fatalf("unexpected reject reason: %q", reason)
	}
	residentialRaw := []byte(`{"ip":"1.2.3.4","isResidential":true}`)
	resInfo, err := parseIppureInfo(residentialRaw)
	if err != nil || !resInfo.Residential() {
		t.Fatalf("expected residential=true, info=%+v err=%v", resInfo, err)
	}
	missingRaw := []byte(`{"ip":"1.2.3.4"}`)
	missingInfo, err := parseIppureInfo(missingRaw)
	if err != nil || missingInfo.Residential() {
		t.Fatalf("missing isResidential must not be residential, info=%+v err=%v", missingInfo, err)
	}
}

func TestRedactProxyHidesCredentials(t *testing.T) {
	u, err := url.Parse("https://secret-token-host.bringyour.test:7149")
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	msg := redactProxy("proxyconnect tcp: lookup secret-token-host.bringyour.test: no such host", u)
	if strings.Contains(msg, "secret-token-host") {
		t.Fatalf("proxy host leaked: %q", msg)
	}
	if !strings.Contains(msg, "<proxy-host>") {
		t.Fatalf("expected redaction marker, got %q", msg)
	}
	invalid := (&Checker{}).CheckProxyURL(context.Background(), "://secret-token")
	if len(invalid.ProbeErrors) == 0 || strings.Contains(invalid.ProbeErrors[0], "secret-token") {
		t.Fatalf("invalid proxy URL leaked credential: %v", invalid.ProbeErrors)
	}
}

func TestParseProbeNames(t *testing.T) {
	targets, err := parseProbeNames("myip, ipwhois")
	if err != nil {
		t.Fatalf("parseProbeNames: %v", err)
	}
	if len(targets) != 2 || targets[0].Name != "myip" || targets[1].Name != "ipwhois" {
		t.Fatalf("unexpected targets: %+v", targets)
	}
	if _, err := parseProbeNames("myip,unknown"); err == nil {
		t.Fatal("expected error for unknown probe")
	}
	if _, err := parseProbeNames(""); err == nil {
		t.Fatal("expected error for empty probes")
	}
}
