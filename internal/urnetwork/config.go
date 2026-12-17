package urnetwork

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Resinat/Resin/internal/config"
)

// Config holds the persisted settings of the Resin URnetwork integration.
type Config struct {
	Enabled      bool   `json:"enabled"`
	LocationID   string `json:"location_id"`
	LocationName string `json:"location_name"`
	LocationType string `json:"location_type"`
	CountryCode  string `json:"country_code"`

	PinProvider bool `json:"pin_provider"`

	TestInterval           config.Duration `json:"test_interval"`
	QuotaRefreshInterval   config.Duration `json:"quota_refresh_interval"`
	LoginRefreshInterval   config.Duration `json:"login_refresh_interval"`
	FailureThreshold       int             `json:"failure_threshold"`
	MinQuotaBytes          int64           `json:"min_quota_bytes"`
	MaxAttemptsPerRotation int             `json:"max_attempts_per_rotation"`

	ProbeTimeout   config.Duration `json:"probe_timeout"`
	Probes         string          `json:"probes"`
	UseScamalytics bool            `json:"use_scamalytics"`
	IDCKeywords    []string        `json:"idc_keywords"`
	IDCASNs        []int           `json:"idc_asns"`

	SignupProxy string `json:"signup_proxy"`
}

func DefaultConfig() Config {
	return Config{
		Enabled:                true,
		PinProvider:            true,
		TestInterval:           config.Duration(5 * time.Minute),
		QuotaRefreshInterval:   config.Duration(5 * time.Minute),
		LoginRefreshInterval:   config.Duration(12 * time.Hour),
		FailureThreshold:       1,
		MinQuotaBytes:          1 << 20, // 1 MiB: below this an account is treated as exhausted
		MaxAttemptsPerRotation: 0,       // 0 = rotate until usable
		ProbeTimeout:           config.Duration(20 * time.Second),
		Probes:                 "myip,ipinfo,ipwhois",
		UseScamalytics:         true,
		IDCKeywords:            []string{},
		IDCASNs:                []int{},
		SignupProxy:            "",
	}
}

// NormalizeAndValidate trims fields and rejects zero durations explicitly so a
// mistaken empty PUT cannot silently disable loops.
func (c Config) NormalizeAndValidate() (Config, error) {
	c.LocationID = strings.TrimSpace(c.LocationID)
	c.LocationName = strings.TrimSpace(c.LocationName)
	c.LocationType = strings.TrimSpace(c.LocationType)
	c.CountryCode = strings.ToLower(strings.TrimSpace(c.CountryCode))
	if c.LocationID == "" {
		c.LocationName = ""
		c.LocationType = ""
		c.CountryCode = ""
	}
	c.Probes = strings.ToLower(strings.TrimSpace(c.Probes))
	if _, err := parseProbeNames(c.Probes); err != nil {
		return c, fmt.Errorf("probes: %w", err)
	}
	if c.TestInterval <= 0 {
		return c, errors.New("test_interval 必须大于 0")
	}
	if d := c.TestInterval.Std(); d < 10*time.Second || d > 24*time.Hour {
		return c, errors.New("test_interval 需在 10s 到 24h 之间")
	}
	if c.QuotaRefreshInterval <= 0 {
		return c, errors.New("quota_refresh_interval 必须大于 0")
	}
	if d := c.QuotaRefreshInterval.Std(); d < 10*time.Second || d > 24*time.Hour {
		return c, errors.New("quota_refresh_interval 需在 10s 到 24h 之间")
	}
	if c.LoginRefreshInterval <= 0 {
		return c, errors.New("login_refresh_interval 必须大于 0")
	}
	if d := c.LoginRefreshInterval.Std(); d < 30*time.Second || d > 7*24*time.Hour {
		return c, errors.New("login_refresh_interval 需在 30s 到 168h 之间")
	}
	if c.FailureThreshold < 1 || c.FailureThreshold > 100 {
		return c, errors.New("failure_threshold 需在 1 到 100 之间")
	}
	if c.MinQuotaBytes < 0 {
		return c, errors.New("min_quota_bytes 不能为负")
	}
	if c.MaxAttemptsPerRotation < 0 {
		return c, errors.New("max_attempts_per_rotation 不能为负")
	}
	if c.ProbeTimeout <= 0 {
		return c, errors.New("probe_timeout 必须大于 0")
	}
	if d := c.ProbeTimeout.Std(); d < time.Second || d > 120*time.Second {
		return c, errors.New("probe_timeout 需在 1s 到 120s 之间")
	}
	// IDC keywords: trim/drop empty/dedupe preserving order.
	kw := make([]string, 0, len(c.IDCKeywords))
	seenKW := map[string]bool{}
	for _, k := range c.IDCKeywords {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		lower := strings.ToLower(k)
		if seenKW[lower] {
			continue
		}
		seenKW[lower] = true
		kw = append(kw, k)
	}
	c.IDCKeywords = kw
	asns := make([]int, 0, len(c.IDCASNs))
	seenASN := map[int]bool{}
	for _, n := range c.IDCASNs {
		if n <= 0 || seenASN[n] {
			continue
		}
		seenASN[n] = true
		asns = append(asns, n)
	}
	c.IDCASNs = asns

	c.SignupProxy = strings.TrimSpace(c.SignupProxy)
	if c.SignupProxy != "" {
		u, err := url.Parse(c.SignupProxy)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return c, errors.New("signup_proxy 格式应为 http(s)://host:port 或 socks5://host:port")
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "socks5", "socks5h":
		default:
			return c, errors.New("signup_proxy 仅支持 http/https/socks5/socks5h")
		}
	}
	return c, nil
}

func (c Config) checkerPolicy() IDCPolicy {
	return IDCPolicy{
		ExtraKeywords: append([]string(nil), c.IDCKeywords...),
		ExtraASNs:     append([]int(nil), c.IDCASNs...),
	}
}
