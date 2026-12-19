package urnetwork

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ExitObservation struct {
	Probe   string `json:"probe"`
	IP      string `json:"ip"`
	Org     string `json:"org,omitempty"`
	ISP     string `json:"isp,omitempty"`
	ASN     string `json:"asn,omitempty"`
	Country string `json:"country,omitempty"`
	Region  string `json:"region,omitempty"`
	City    string `json:"city,omitempty"`

	Hosting    *bool `json:"hosting,omitempty"`
	IPAPIProxy *bool `json:"ipapi_proxy,omitempty"`
	Mobile     *bool `json:"mobile,omitempty"`

	ScamalyticsDatacenter       []string `json:"scamalytics_datacenter,omitempty"`
	ScamalyticsResidentialProxy string   `json:"scamalytics_residential_proxy,omitempty"`
	ScamalyticsScore            *int     `json:"scamalytics_score,omitempty"`
	ScamalyticsISP              string   `json:"scamalytics_isp,omitempty"`

	IDC          bool     `json:"idc"`
	Reasons      []string `json:"reasons,omitempty"`
	Verified     bool     `json:"verified"`
	LookupErrors []string `json:"lookup_errors,omitempty"`
}

// IppureCheck is the mandatory residential verdict from
// https://my.ippure.com/v1/info queried through the candidate proxy.
type IppureCheck struct {
	IP            string `json:"ip,omitempty"`
	ASN           int    `json:"asn,omitempty"`
	Organization  string `json:"asOrganization,omitempty"`
	FraudScore    *int   `json:"fraudScore,omitempty"`
	IsResidential *bool  `json:"isResidential,omitempty"`
	IsBroadcast   *bool  `json:"isBroadcast,omitempty"`
}

const maxAcceptableFraudScore = 20

var allowedResidentialISPs = []struct {
	Name     string
	Keywords []string
	ASNs     []string
}{
	{Name: "AT&T", Keywords: []string{"at&t"}, ASNs: []string{"as7018"}},
	{Name: "RCN", Keywords: []string{"rcn"}, ASNs: []string{"as6079"}},
	{Name: "Google Fiber", Keywords: []string{"google fiber"}, ASNs: []string{"as16591"}},
	{Name: "Cox", Keywords: []string{"cox", "glide student"}, ASNs: []string{"as22773"}},
	{Name: "Windstream", Keywords: []string{"windstream"}, ASNs: []string{"as7029"}},
}

func (c *IppureCheck) Residential() bool {
	return c != nil && c.IsResidential != nil && *c.IsResidential
}

// FraudScoreBelowLimit requires an explicit fraudScore below 20; missing scores
// are rejected so an unclassified exit never gets pinned.
func (c *IppureCheck) FraudScoreBelowLimit() bool {
	return c != nil && c.FraudScore != nil && *c.FraudScore < maxAcceptableFraudScore
}

func matchAllowedResidentialISP(text string) string {
	low := strings.ToLower(strings.TrimSpace(text))
	if low == "" {
		return ""
	}
	for _, def := range allowedResidentialISPs {
		for _, kw := range def.Keywords {
			if strings.Contains(low, kw) {
				return def.Name
			}
		}
		for _, asn := range def.ASNs {
			if strings.Contains(low, asn) {
				return def.Name
			}
		}
	}
	return ""
}

// assessAllowedISP checks every non-empty ISP/Org observation label against the
// allowlist. When observations carry no ISP label, fall back to ippure org.
func assessAllowedISP(observations []ExitObservation, ippure *IppureCheck) (string, []string, bool) {
	matched := ""
	allOK := true
	seen := make([]string, 0, 4)
	for _, o := range observations {
		for _, v := range []string{o.Org, o.ISP} {
			v = strings.TrimSpace(v)
			if v == "" {
				continue
			}
			if !containsString(seen, v) {
				seen = append(seen, v)
			}
			if label := matchAllowedResidentialISP(v); label == "" {
				allOK = false
			} else if matched == "" {
				matched = label
			}
		}
	}
	if len(seen) == 0 && ippure != nil {
		if label := matchAllowedResidentialISP(ippure.Organization); label != "" {
			return label, seen, true
		}
	}
	if !allOK || matched == "" {
		return matched, seen, false
	}
	return matched, seen, true
}

type CheckResult struct {
	Observations []ExitObservation `json:"observations"`
	Ippure       *IppureCheck      `json:"ippure,omitempty"`
	ProbeErrors  []string          `json:"probe_errors,omitempty"`
	IDC          bool              `json:"idc"`
	Verified     bool              `json:"verified"`
	Reasons      []string          `json:"reasons,omitempty"`
}

func (r CheckResult) Acceptable() bool {
	if !(r.Verified && !r.IDC && len(r.ProbeErrors) == 0 && len(r.Observations) > 0 &&
		r.Ippure.Residential() && r.Ippure.FraudScoreBelowLimit()) {
		return false
	}
	_, _, ok := assessAllowedISP(r.Observations, r.Ippure)
	return ok
}

// Summary returns a compact human-readable summary of the failure reasons.
func (r CheckResult) Summary() string {
	if len(r.Reasons) > 0 {
		return truncate(strings.Join(r.Reasons, " | "), 500)
	}
	if len(r.ProbeErrors) > 0 {
		return "探测失败: " + truncate(strings.Join(r.ProbeErrors, " | "), 400)
	}
	return "出口检测未通过"
}

type IDCPolicy struct {
	ExtraKeywords []string
	ExtraASNs     []int
}

var defaultIDCKeywords = []string{
	"amazon", "aws", "google cloud", "google llc", "microsoft", "azure", "oracle",
	"digitalocean", "digital ocean", "vultr", "choopa", "linode", "akamai",
	"hetzner", "ovh", "contabo", "leaseweb", "m247", "colocrossing", "colocation",
	"psychz", "frantech", "buyvm", "hostpapa", "gocodeit", "3xk tech",
	"atlas networks", "zenlayer", "alibaba", "aliyun", "tencent cloud",
	"huawei cloud", "scaleway", "upcloud", "ionos", "rackspace", "equinix",
	"datacamp", "cdn77", "constant company", "servers.com", "netcup", "aeza",
	"pq hosting", "stark industries", "melbicom", "hostinger", "godaddy",
	"bluehost", "namecheap", "cloudflare", "fastly", "datacenter", "data center",
	"hosting", "dedicated server", "vps", "cloud services", "cloud hosting",
	"server farm", "serverfarm", "webhost", "ip transit", "colocation america",
}

var defaultIDCASNs = map[int]string{
	16509:  "Amazon",
	14618:  "Amazon",
	15169:  "Google",
	396982: "Google Cloud",
	8075:   "Microsoft",
	14061:  "DigitalOcean",
	20473:  "Vultr/Choopa",
	63949:  "Akamai/Linode",
	24940:  "Hetzner",
	16276:  "OVH",
	51167:  "Contabo",
	9009:   "M247",
	36352:  "ColoCrossing",
	31898:  "Oracle",
	132203: "Tencent Cloud",
	45102:  "Alibaba Cloud",
	136907: "Huawei Cloud",
	13335:  "Cloudflare",
	54113:  "Fastly",
	60068:  "CDN77",
	200373: "3xK Tech",
	21743:  "Atlas Networks",
}

type ProbeTarget struct {
	Name string
	URL  string
}

var defaultProbeTargets = []ProbeTarget{
	{Name: "myip", URL: "https://api.bringyour.com/my-ip-info"},
	{Name: "ipinfo", URL: "https://ipinfo.io/json"},
	{Name: "ipwhois", URL: "https://ipwho.is/"},
}

const ippureInfoURL = "https://my.ippure.com/v1/info"

func parseProbeNames(csv string) ([]ProbeTarget, error) {
	known := map[string]ProbeTarget{}
	for _, p := range defaultProbeTargets {
		known[p.Name] = p
	}
	parts := strings.Split(csv, ",")
	var out []ProbeTarget
	seen := map[string]bool{}
	for _, part := range parts {
		name := strings.ToLower(strings.TrimSpace(part))
		if name == "" {
			continue
		}
		target, ok := known[name]
		if !ok {
			return nil, fmt.Errorf("未知探测端点 %q（可选: myip, ipinfo, ipwhois）", part)
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, target)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("probes 至少需要一个端点（myip, ipinfo, ipwhois）")
	}
	return out, nil
}

// Checker probes exit IPs through a proxy and classifies them as IDC or not.
type Checker struct {
	Probes       []ProbeTarget
	ProbeTimeout time.Duration
	Policy       IDCPolicy
	Enricher     *Enricher
	UserAgent    string
}

func NewChecker(probeNamesCSV string, probeTimeout time.Duration, policy IDCPolicy, useScamalytics bool) (*Checker, error) {
	targets, err := parseProbeNames(probeNamesCSV)
	if err != nil {
		return nil, err
	}
	if probeTimeout <= 0 {
		probeTimeout = 20 * time.Second
	}
	directHTTP, err := newHTTPClient("", 20*time.Second)
	if err != nil {
		return nil, err
	}
	return &Checker{
		Probes:       targets,
		ProbeTimeout: probeTimeout,
		Policy:       policy,
		Enricher:     newEnricher(directHTTP, useScamalytics),
		UserAgent:    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
	}, nil
}

// CheckProxyURL checks a proxy URL string.
func (c *Checker) CheckProxyURL(ctx context.Context, rawURL string) CheckResult {
	proxyURL, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || proxyURL.Scheme == "" || proxyURL.Host == "" {
		return CheckResult{ProbeErrors: []string{"无效的代理 URL"}}
	}
	return c.CheckProxy(ctx, proxyURL)
}

// redactProxy keeps proxy credentials (tokens embedded in the host or userinfo)
// out of persisted errors and logs.
func redactProxy(s string, proxyURL *url.URL) string {
	if proxyURL == nil {
		return s
	}
	if full := proxyURL.String(); len(full) >= 8 {
		s = strings.ReplaceAll(s, full, "<proxy>")
	}
	if proxyURL.User != nil {
		if user := proxyURL.User.Username(); len(user) >= 6 {
			s = strings.ReplaceAll(s, user, "<redacted>")
		}
		if pass, ok := proxyURL.User.Password(); ok && len(pass) >= 6 {
			s = strings.ReplaceAll(s, pass, "<redacted>")
		}
	}
	if host := proxyURL.Host; len(host) >= 6 {
		s = strings.ReplaceAll(s, host, "<proxy>")
	}
	if hostname := proxyURL.Hostname(); len(hostname) >= 6 {
		s = strings.ReplaceAll(s, hostname, "<proxy-host>")
	}
	return s
}

func (c *Checker) CheckProxy(ctx context.Context, proxyURL *url.URL) CheckResult {
	client, err := newProxyHTTPClient(proxyURL, c.ProbeTimeout)
	if err != nil {
		return CheckResult{ProbeErrors: []string{redactProxy(err.Error(), proxyURL)}}
	}

	type probeOutcome struct {
		target ProbeTarget
		obs    ExitObservation
		err    error
	}
	outcomes := make([]probeOutcome, len(c.Probes))
	var ippure *IppureCheck
	var ippureErr error
	var wg sync.WaitGroup
	for i, target := range c.Probes {
		wg.Add(1)
		go func(i int, target ProbeTarget) {
			defer wg.Done()
			obs, err := c.runProbe(ctx, client, target)
			outcomes[i] = probeOutcome{target: target, obs: obs, err: err}
		}(i, target)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		ippure, ippureErr = c.runIppureProbe(ctx, client)
	}()
	wg.Wait()

	var result CheckResult
	if ippureErr != nil {
		result.ProbeErrors = append(result.ProbeErrors, redactProxy("ippure: "+ippureErr.Error(), proxyURL))
	} else {
		result.Ippure = ippure
	}
	for _, outcome := range outcomes {
		if outcome.err != nil {
			msg := redactProxy(fmt.Sprintf("%s: %v", outcome.target.Name, outcome.err), proxyURL)
			result.ProbeErrors = append(result.ProbeErrors, msg)
			continue
		}
		obs := outcome.obs
		obs.Probe = outcome.target.Name
		// Enrich each observed exit IP (the Enricher caches by IP, so probes
		// seeing the same provider address share the lookups). Keep one
		// observation per probe so per-probe verdicts stay visible.
		data := c.Enricher.Enrich(ctx, obs.IP)
		applyEnrichment(&obs, data)
		result.Observations = append(result.Observations, obs)
	}

	type ipAggregate struct {
		reasons    []string
		unverified bool
	}
	agg := map[string]*ipAggregate{}
	var aggOrder []string
	ensureAgg := func(ip string) *ipAggregate {
		a, ok := agg[ip]
		if !ok {
			a = &ipAggregate{}
			agg[ip] = a
			aggOrder = append(aggOrder, ip)
		}
		return a
	}
	for i := range result.Observations {
		obs := &result.Observations[i]
		idc, reasons, verified := classifyExit(obs, c.Policy)
		obs.IDC = idc
		obs.Reasons = reasons
		obs.Verified = verified
		if idc {
			result.IDC = true
			a := ensureAgg(obs.IP)
			for _, r := range reasons {
				if !containsString(a.reasons, r) {
					a.reasons = append(a.reasons, r)
				}
			}
		} else if !verified {
			ensureAgg(obs.IP).unverified = true
		}
	}
	for _, ip := range aggOrder {
		a := agg[ip]
		if len(a.reasons) > 0 {
			sort.Strings(a.reasons)
			result.Reasons = append(result.Reasons, fmt.Sprintf("%s: %s", ip, strings.Join(a.reasons, "; ")))
		} else if a.unverified {
			result.Reasons = append(result.Reasons, fmt.Sprintf("%s: 无法判定（缺少 IP 情报）", ip))
		}
	}

	result.Verified = len(result.Observations) > 0 && len(result.ProbeErrors) == 0
	for _, obs := range result.Observations {
		if !obs.Verified {
			result.Verified = false
			break
		}
	}
	if len(result.ProbeErrors) > 0 {
		for _, pe := range result.ProbeErrors {
			result.Reasons = append(result.Reasons, "探测失败 "+pe)
		}
		result.IDC = false
		result.Verified = false
	}
	// Mandatory residential gate: only isResidential=true from ippure is
	// accepted; false or missing (or probe failure above) must rotate.
	if result.Ippure != nil && !result.Ippure.Residential() {
		result.IDC = true
		if result.Ippure.IsResidential == nil {
			result.Reasons = append(result.Reasons, "ippure: isResidential 字段缺失")
		} else {
			result.Reasons = append(result.Reasons, ippureRejectReason(result.Ippure))
		}
	}
	// ISP allowlist and fraud score gates apply only when the probe set itself
	// succeeded; otherwise present the real probe errors instead of a bogus
	// "missing ISP" reason.
	if len(result.ProbeErrors) == 0 && len(result.Observations) > 0 {
		if result.Ippure != nil && result.Ippure.Residential() {
			if result.Ippure.FraudScore == nil {
				result.Reasons = append(result.Reasons, "ippure: fraud_score 字段缺失")
			} else if *result.Ippure.FraudScore >= maxAcceptableFraudScore {
				result.Reasons = append(result.Reasons, fmt.Sprintf("ippure: fraud_score=%d >= %d", *result.Ippure.FraudScore, maxAcceptableFraudScore))
			}
		}
		if _, seen, ok := assessAllowedISP(result.Observations, result.Ippure); !ok {
			detail := "无 ISP 信息"
			if len(seen) > 0 {
				detail = strings.Join(seen, " / ")
			}
			result.Reasons = append(result.Reasons, "ISP 不在白名单（AT&T/RCN/Google Fiber/Cox/Windstream）: "+truncate(detail, 200))
		}
	}
	return result
}

func (c *Checker) runIppureProbe(ctx context.Context, client *http.Client) (*IppureCheck, error) {
	reqCtx, cancel := context.WithTimeout(ctx, c.ProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, ippureInfoURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncate(strings.TrimSpace(string(raw)), 160))
	}
	return parseIppureInfo(raw)
}

func parseIppureInfo(raw []byte) (*IppureCheck, error) {
	var out IppureCheck
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("解析 ippure 失败: %w", err)
	}
	return &out, nil
}

func ippureRejectReason(v *IppureCheck) string {
	parts := make([]string, 0, 4)
	if v.IP != "" {
		parts = append(parts, "ip="+v.IP)
	}
	if v.ASN > 0 {
		parts = append(parts, fmt.Sprintf("asn=%d", v.ASN))
	}
	if v.Organization != "" {
		parts = append(parts, "org="+v.Organization)
	}
	if v.FraudScore != nil {
		parts = append(parts, fmt.Sprintf("fraud_score=%d", *v.FraudScore))
	}
	if len(parts) == 0 {
		return "ippure: isResidential=false"
	}
	return "ippure: isResidential=false（" + strings.Join(parts, ", ") + "）"
}

func newProxyHTTPClient(proxyURL *url.URL, timeout time.Duration) (*http.Client, error) {
	if proxyURL == nil || proxyURL.Scheme == "" || proxyURL.Host == "" {
		return nil, fmt.Errorf("无效的代理地址")
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

func (c *Checker) runProbe(ctx context.Context, client *http.Client, target ProbeTarget) (ExitObservation, error) {
	reqCtx, cancel := context.WithTimeout(ctx, c.ProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target.URL, nil)
	if err != nil {
		return ExitObservation{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return ExitObservation{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return ExitObservation{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return ExitObservation{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncate(strings.TrimSpace(string(raw)), 160))
	}
	switch target.Name {
	case "myip":
		return parseMyIPInfo(raw)
	case "ipinfo":
		return parseIPInfo(raw)
	case "ipwhois":
		return parseIPWhois(raw)
	default:
		return ExitObservation{}, fmt.Errorf("未知探测端点 %q", target.Name)
	}
}

func parseMyIPInfo(raw []byte) (ExitObservation, error) {
	var out struct {
		Info struct {
			IP       string `json:"ip"`
			Location struct {
				City    string `json:"city"`
				Region  string `json:"region"`
				Country struct {
					Code string `json:"code"`
					Name string `json:"name"`
				} `json:"country"`
			} `json:"location"`
			ASN struct {
				Number       int    `json:"number"`
				Organization string `json:"organization"`
			} `json:"asn"`
		} `json:"info"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return ExitObservation{}, fmt.Errorf("解析 my-ip-info 失败: %w", err)
	}
	if out.Info.IP == "" {
		return ExitObservation{}, errors.New("my-ip-info 未返回 IP")
	}
	obs := ExitObservation{
		IP:      out.Info.IP,
		Org:     out.Info.ASN.Organization,
		City:    out.Info.Location.City,
		Region:  out.Info.Location.Region,
		Country: out.Info.Location.Country.Code,
	}
	if out.Info.ASN.Number > 0 {
		obs.ASN = fmt.Sprintf("AS%d %s", out.Info.ASN.Number, out.Info.ASN.Organization)
	}
	return obs, nil
}

func parseIPInfo(raw []byte) (ExitObservation, error) {
	var out struct {
		IP      string `json:"ip"`
		Org     string `json:"org"`
		City    string `json:"city"`
		Region  string `json:"region"`
		Country string `json:"country"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return ExitObservation{}, fmt.Errorf("解析 ipinfo 失败: %w", err)
	}
	if out.IP == "" {
		return ExitObservation{}, errors.New("ipinfo 未返回 IP")
	}
	obs := ExitObservation{
		IP: out.IP, City: out.City, Region: out.Region, Country: out.Country,
	}
	if strings.HasPrefix(strings.ToUpper(out.Org), "AS") {
		obs.ASN = out.Org
		if i := strings.IndexByte(out.Org, ' '); i > 0 {
			obs.Org = strings.TrimSpace(out.Org[i+1:])
		}
	} else {
		obs.Org = out.Org
	}
	return obs, nil
}

func parseIPWhois(raw []byte) (ExitObservation, error) {
	var out struct {
		IP         string `json:"ip"`
		Success    bool   `json:"success"`
		Message    string `json:"message"`
		Country    string `json:"country"`
		Region     string `json:"region"`
		City       string `json:"city"`
		Connection struct {
			ASN    int    `json:"asn"`
			Org    string `json:"org"`
			ISP    string `json:"isp"`
			Domain string `json:"domain"`
		} `json:"connection"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return ExitObservation{}, fmt.Errorf("解析 ipwho.is 失败: %w", err)
	}
	if !out.Success || out.IP == "" {
		msg := out.Message
		if msg == "" {
			msg = "未返回 IP"
		}
		return ExitObservation{}, fmt.Errorf("ipwho.is: %s", msg)
	}
	obs := ExitObservation{
		IP:      out.IP,
		Org:     out.Connection.Org,
		ISP:     out.Connection.ISP,
		Country: out.Country,
		Region:  out.Region,
		City:    out.City,
	}
	if out.Connection.ASN > 0 {
		obs.ASN = fmt.Sprintf("AS%d %s", out.Connection.ASN, out.Connection.Org)
	}
	return obs, nil
}

// ---- Enrichment (direct lookups independent of the proxy egress) ----

type ipAPIData struct {
	Status  string `json:"status"`
	Message string `json:"message"`
	Query   string `json:"query"`
	ISP     string `json:"isp"`
	Org     string `json:"org"`
	AS      string `json:"as"`
	Hosting *bool  `json:"hosting"`
	Proxy   *bool  `json:"proxy"`
	Mobile  *bool  `json:"mobile"`
	Country string `json:"country"`
	Region  string `json:"regionName"`
	City    string `json:"city"`
}

type scamalyticsData struct {
	Datacenter       []string
	ResidentialProxy string
	ISP              string
	Score            *int
}

type enrichData struct {
	ipAPI    *ipAPIData
	ipAPIErr error
	scam     *scamalyticsData
	scamErr  error
}

type enrichEntry struct {
	ready chan struct{}
	data  *enrichData
}

type Enricher struct {
	http           *http.Client
	useScamalytics bool
	ua             string

	mu    sync.Mutex
	cache map[string]*enrichEntry
}

func newEnricher(httpClient *http.Client, useScamalytics bool) *Enricher {
	return &Enricher{
		http:           httpClient,
		useScamalytics: useScamalytics,
		ua:             "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
		cache:          map[string]*enrichEntry{},
	}
}

func (e *Enricher) Enrich(ctx context.Context, ip string) *enrichData {
	e.mu.Lock()
	if entry, ok := e.cache[ip]; ok {
		e.mu.Unlock()
		select {
		case <-entry.ready:
			return entry.data
		case <-ctx.Done():
			return &enrichData{ipAPIErr: ctx.Err(), scamErr: ctx.Err()}
		}
	}
	entry := &enrichEntry{ready: make(chan struct{})}
	e.cache[ip] = entry
	e.mu.Unlock()

	data := &enrichData{}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		data.ipAPI, data.ipAPIErr = e.lookupIPAPI(ctx, ip)
	}()
	if e.useScamalytics {
		wg.Add(1)
		go func() {
			defer wg.Done()
			data.scam, data.scamErr = e.lookupScamalytics(ctx, ip)
		}()
	}
	wg.Wait()
	entry.data = data
	close(entry.ready)
	return data
}

func (e *Enricher) lookupIPAPI(ctx context.Context, ip string) (*ipAPIData, error) {
	endpoint := "http://ip-api.com/json/" + url.PathEscape(ip) +
		"?fields=status,message,query,isp,org,as,hosting,proxy,mobile,country,regionName,city"
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * 1500 * time.Millisecond):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", userAgent)
		resp, err := e.http.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("ip-api HTTP %d", resp.StatusCode)
			if resp.StatusCode == http.StatusTooManyRequests {
				continue
			}
			break
		}
		var out ipAPIData
		if err := json.Unmarshal(raw, &out); err != nil {
			lastErr = fmt.Errorf("解析 ip-api 失败: %w", err)
			continue
		}
		if out.Status != "success" {
			msg := out.Message
			if msg == "" {
				msg = "查询失败"
			}
			lastErr = fmt.Errorf("ip-api: %s", msg)
			if strings.Contains(strings.ToLower(msg), "too many") {
				continue
			}
			return nil, lastErr
		}
		return &out, nil
	}
	if lastErr == nil {
		lastErr = errors.New("ip-api 查询失败")
	}
	return nil, lastErr
}

var (
	reScamDatacenter = regexp.MustCompile(`(?s)<th>Datacenter</th>\s*<td>\s*<div[^>]*>([^<]+)</div>`)
	reScamResProxy   = regexp.MustCompile(`(?s)<th>Residential Proxy</th>\s*<td>\s*<div[^>]*>([^<]+)</div>`)
	reScamISP        = regexp.MustCompile(`(?s)<th>ISP Name</th>\s*<td>\s*(?:<a[^>]*>)?([^<]+)`)
	reScamScore      = regexp.MustCompile(`apply a risk score of (\d+)/100`)
)

func (e *Enricher) lookupScamalytics(ctx context.Context, ip string) (*scamalyticsData, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "https://scamalytics.com/ip/"+url.PathEscape(ip), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", e.ua)
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	resp, err := e.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("scamalytics HTTP %d", resp.StatusCode)
	}
	return parseScamalyticsHTML(string(raw))
}

func parseScamalyticsHTML(html string) (*scamalyticsData, error) {
	out := &scamalyticsData{}
	for _, m := range reScamDatacenter.FindAllStringSubmatch(html, -1) {
		v := strings.TrimSpace(m[1])
		if v != "" {
			out.Datacenter = append(out.Datacenter, v)
		}
	}
	if len(out.Datacenter) == 0 {
		return nil, errors.New("scamalytics 页面未找到 Datacenter 判定（可能被挑战页拦截）")
	}
	if m := reScamResProxy.FindStringSubmatch(html); len(m) == 2 {
		out.ResidentialProxy = strings.TrimSpace(m[1])
	}
	if m := reScamISP.FindStringSubmatch(html); len(m) == 2 {
		out.ISP = strings.TrimSpace(m[1])
	}
	if m := reScamScore.FindStringSubmatch(html); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil {
			out.Score = &n
		}
	}
	return out, nil
}

func applyEnrichment(obs *ExitObservation, data *enrichData) {
	if data == nil {
		return
	}
	if data.ipAPI != nil {
		d := data.ipAPI
		obs.Hosting = d.Hosting
		obs.IPAPIProxy = d.Proxy
		obs.Mobile = d.Mobile
		if obs.Org == "" {
			obs.Org = d.Org
		}
		if obs.ISP == "" {
			obs.ISP = d.ISP
		}
		if obs.ASN == "" {
			obs.ASN = d.AS
		} else if d.AS != "" && !strings.Contains(obs.ASN, d.AS) {
			obs.ASN = obs.ASN + "; " + d.AS
		}
		if obs.Country == "" {
			obs.Country = d.Country
		}
		if obs.Region == "" {
			obs.Region = d.Region
		}
		if obs.City == "" {
			obs.City = d.City
		}
	} else if data.ipAPIErr != nil {
		obs.LookupErrors = append(obs.LookupErrors, "ip-api: "+data.ipAPIErr.Error())
	}
	if data.scam != nil {
		obs.ScamalyticsDatacenter = data.scam.Datacenter
		obs.ScamalyticsResidentialProxy = data.scam.ResidentialProxy
		obs.ScamalyticsScore = data.scam.Score
		obs.ScamalyticsISP = data.scam.ISP
	} else if data.scamErr != nil {
		obs.LookupErrors = append(obs.LookupErrors, "scamalytics: "+data.scamErr.Error())
	}
}

var reASN = regexp.MustCompile(`(?i)\bAS(\d+)\b`)

func classifyExit(obs *ExitObservation, policy IDCPolicy) (idc bool, reasons []string, verified bool) {
	if obs.Hosting != nil && *obs.Hosting {
		reasons = append(reasons, "ip-api hosting=true")
	}
	for _, dc := range obs.ScamalyticsDatacenter {
		if strings.EqualFold(strings.TrimSpace(dc), "yes") {
			reasons = append(reasons, "scamalytics datacenter=yes")
			break
		}
	}

	combined := strings.ToLower(strings.Join([]string{
		obs.Org, obs.ISP, obs.ASN, obs.ScamalyticsISP,
	}, " | "))
	keywords := make([]string, 0, len(defaultIDCKeywords)+len(policy.ExtraKeywords))
	keywords = append(keywords, defaultIDCKeywords...)
	for _, k := range policy.ExtraKeywords {
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			keywords = append(keywords, k)
		}
	}
	seenReason := map[string]bool{}
	for _, kw := range keywords {
		if kw == "" || seenReason[kw] {
			continue
		}
		if strings.Contains(combined, kw) {
			seenReason[kw] = true
			reasons = append(reasons, fmt.Sprintf("命中机房关键词 %q", kw))
		}
	}

	asns := matchASNs(combined)
	for _, asn := range asns {
		if name, ok := defaultIDCASNs[asn]; ok {
			reasons = append(reasons, fmt.Sprintf("AS%d 属于机房网络（%s）", asn, name))
		}
	}
	for _, extra := range policy.ExtraASNs {
		if extra <= 0 {
			continue
		}
		for _, asn := range asns {
			if asn == extra {
				reasons = append(reasons, fmt.Sprintf("AS%d 命中自定义机房 ASN", asn))
			}
		}
	}

	verified = obs.Hosting != nil ||
		len(obs.ScamalyticsDatacenter) > 0 ||
		strings.TrimSpace(obs.Org+obs.ISP+obs.ASN+obs.ScamalyticsISP) != ""
	idc = len(reasons) > 0
	if len(reasons) > 0 {
		sort.Strings(reasons)
	}
	return idc, uniqueStrings(reasons), verified
}

func matchASNs(s string) []int {
	matches := reASN.FindAllStringSubmatch(s, -1)
	var out []int
	seen := map[int]bool{}
	for _, m := range matches {
		if len(m) != 2 {
			continue
		}
		n, err := strconv.Atoi(m[1])
		if err != nil || n <= 0 || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	sort.Ints(out)
	return out
}

func uniqueStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := in[:0]
	var prev string
	for i, s := range in {
		if i > 0 && s == prev {
			continue
		}
		out = append(out, s)
		prev = s
	}
	return out
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
