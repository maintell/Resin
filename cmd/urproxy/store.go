package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Resinat/Resin/internal/urnetwork"
)

const stateVersion = 1

type State struct {
	Version  int        `json:"version"`
	Accounts []*Account `json:"accounts"`
}

type Account struct {
	NetworkID   string    `json:"network_id"`
	NetworkName string    `json:"network_name"`
	Seedphrase  string    `json:"seedphrase"`
	ByJWT       string    `json:"by_jwt,omitempty"`
	APIKey      string    `json:"api_key,omitempty"`
	CreatedAt   time.Time `json:"created_at"`

	Proxy *ProvisionedProxy `json:"proxy,omitempty"`
	// Attempts counts proxy create+probe attempts made for this account.
	Attempts int `json:"attempts,omitempty"`
	// TriedProviderIDs remembers providers already tested in --pin mode.
	TriedProviderIDs []string `json:"tried_provider_ids,omitempty"`
	LastError        string   `json:"last_error,omitempty"`
}

type locationInfo struct {
	LocationID    string `json:"location_id"`
	Name          string `json:"name,omitempty"`
	LocationType  string `json:"location_type,omitempty"`
	CountryCode   string `json:"country_code,omitempty"`
	ProviderCount int    `json:"provider_count,omitempty"`
}

type ProvisionedProxy struct {
	ClientID       string `json:"client_id"`
	HTTPSProxyURL  string `json:"https_proxy_url"`
	HTTPProxyURL   string `json:"http_proxy_url,omitempty"`
	ProxyHost      string `json:"proxy_host,omitempty"`
	HTTPSProxyPort int    `json:"https_proxy_port,omitempty"`
	AuthToken      string `json:"auth_token,omitempty"`
	Description    string `json:"description,omitempty"`

	Location         *locationInfo               `json:"location,omitempty"`
	PinnedProviderID string                      `json:"pinned_provider_id,omitempty"`
	ExitIPs          []urnetwork.ExitObservation `json:"exit_ips,omitempty"`
	AcceptedAt       time.Time                   `json:"accepted_at"`
}

func newState() *State {
	return &State{Version: stateVersion}
}

func LoadState(path string) (*State, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return newState(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("读取状态文件 %s 失败: %w", path, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return newState(), nil
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("解析状态文件 %s 失败: %w", path, err)
	}
	if st.Version == 0 {
		st.Version = stateVersion
	}
	for _, acct := range st.Accounts {
		if acct == nil {
			continue
		}
		if acct.TriedProviderIDs == nil {
			acct.TriedProviderIDs = []string{}
		}
	}
	return &st, nil
}

func SaveState(path string, st *State) error {
	st.Version = stateVersion
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("编码状态失败: %w", err)
	}
	raw = append(raw, '\n')
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("创建状态目录 %s 失败: %w", dir, err)
		}
	}
	tmp, err := os.CreateTemp(dir, ".urproxy-state-*.tmp")
	if err != nil {
		return fmt.Errorf("写入状态临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("写入状态临时文件失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭状态临时文件失败: %w", err)
	}
	_ = os.Chmod(tmpName, 0o600)
	if err := os.Rename(tmpName, path); err != nil {
		// Windows can refuse a rename over an existing file in some
		// configurations; fall back to a direct write.
		if writeErr := os.WriteFile(path, raw, 0o600); writeErr != nil {
			return fmt.Errorf("保存状态文件 %s 失败: %w (rename: %v)", path, writeErr, err)
		}
		_ = os.Remove(tmpName)
	}
	cleanup = false
	_ = os.Chmod(path, 0o600)
	return nil
}

func (st *State) FindAccount(query string) *Account {
	q := strings.TrimSpace(query)
	if q == "" {
		return nil
	}
	for _, acct := range st.Accounts {
		if acct == nil {
			continue
		}
		if acct.NetworkID == q || strings.EqualFold(acct.NetworkName, q) {
			return acct
		}
	}
	return nil
}

// WriteProxyList rewrites the accepted HTTPS proxy URI list from state.
// Resin accepts this URI-line format as a local subscription.
func WriteProxyList(path string, st *State) error {
	var lines []string
	for _, acct := range st.Accounts {
		if acct == nil || acct.Proxy == nil || acct.Proxy.HTTPSProxyURL == "" {
			continue
		}
		lines = append(lines, acct.Proxy.HTTPSProxyURL)
	}
	// Keep deterministic ordering by account creation time.
	sort.SliceStable(lines, func(i, j int) bool { return lines[i] < lines[j] })
	content := strings.Join(lines, "\n")
	if content != "" {
		content += "\n"
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("创建输出目录 %s 失败: %w", dir, err)
		}
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return fmt.Errorf("写入代理列表 %s 失败: %w", path, err)
	}
	_ = os.Chmod(path, 0o600)
	return nil
}

func maskSecret(s string) string {
	if len(s) <= 8 {
		if s == "" {
			return ""
		}
		return "***"
	}
	return s[:4] + "..." + s[len(s)-4:]
}

func truncate(s string, max int) string {
	return urnetwork.Truncate(s, max)
}
