package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Resinat/Resin/internal/node"
	"github.com/Resinat/Resin/internal/urnetwork"
)

func (s *ControlPlaneService) urManager() (*urnetwork.Manager, error) {
	if s == nil || s.URMgr == nil {
		return nil, internal("urnetwork manager is not initialized", nil)
	}
	return s.URMgr, nil
}

func formatUnixNano(ns int64) string {
	if ns <= 0 {
		return ""
	}
	return time.Unix(0, ns).UTC().Format(time.RFC3339Nano)
}

func (s *ControlPlaneService) GetURConfig() (urnetwork.Config, error) {
	mgr, err := s.urManager()
	if err != nil {
		return urnetwork.Config{}, err
	}
	return mgr.Config(), nil
}

func (s *ControlPlaneService) UpdateURConfig(cfg urnetwork.Config) (urnetwork.Config, error) {
	mgr, err := s.urManager()
	if err != nil {
		return urnetwork.Config{}, err
	}
	updated, err := mgr.UpdateConfig(cfg)
	if err != nil {
		return urnetwork.Config{}, invalidArg(err.Error())
	}
	return updated, nil
}

type URNetworkProxyResponse struct {
	ClientID            string                      `json:"client_id"`
	Status              string                      `json:"status"`
	Description         string                      `json:"description,omitempty"`
	LocationID          string                      `json:"location_id,omitempty"`
	LocationName        string                      `json:"location_name,omitempty"`
	LocationType        string                      `json:"location_type,omitempty"`
	CountryCode         string                      `json:"country_code,omitempty"`
	PinnedProviderID    string                      `json:"pinned_provider_id,omitempty"`
	NodeHash            string                      `json:"node_hash,omitempty"`
	ExitIPs             []urnetwork.ExitObservation `json:"exit_ips"`
	CreatedAt           string                      `json:"created_at,omitempty"`
	AcceptedAt          string                      `json:"accepted_at,omitempty"`
	LastTestedAt        string                      `json:"last_tested_at,omitempty"`
	LastTestOK          bool                        `json:"last_test_ok"`
	LastTestError       string                      `json:"last_test_error,omitempty"`
	ConsecutiveFailures int                         `json:"consecutive_failures"`
	NodeInPool          bool                        `json:"node_in_pool"`
	NodeHealthy         bool                        `json:"node_healthy"`
	NodeCircuitOpen     bool                        `json:"node_circuit_open"`
	NodeEgressIP        string                      `json:"node_egress_ip,omitempty"`
	NodeLastError       string                      `json:"node_last_error,omitempty"`
}

type URNetworkAccountResponse struct {
	NetworkID              string                  `json:"network_id"`
	NetworkName            string                  `json:"network_name"`
	Enabled                bool                    `json:"enabled"`
	Status                 string                  `json:"status"`
	LastError              string                  `json:"last_error,omitempty"`
	CreatedAt              string                  `json:"created_at,omitempty"`
	UpdatedAt              string                  `json:"updated_at,omitempty"`
	LastLoginAt            string                  `json:"last_login_at,omitempty"`
	LastQuotaAt            string                  `json:"last_quota_at,omitempty"`
	QuotaStartBytes        int64                   `json:"quota_start_bytes"`
	QuotaBalanceBytes      int64                   `json:"quota_balance_bytes"`
	QuotaOpenTransferBytes int64                   `json:"quota_open_transfer_bytes"`
	QuotaResetAt           string                  `json:"quota_reset_at,omitempty"`
	PlanLabel              string                  `json:"plan_label,omitempty"`
	HasSeedphrase          bool                    `json:"has_seedphrase"`
	HasJWT                 bool                    `json:"has_jwt"`
	HasAPIKey              bool                    `json:"has_api_key"`
	Proxy                  *URNetworkProxyResponse `json:"proxy,omitempty"`
}

type URNetworkCreateAccountsResponse struct {
	Requested         int                        `json:"requested"`
	Created           []URNetworkAccountResponse `json:"created"`
	Error             string                     `json:"error,omitempty"`
	RetryAfterSeconds int                        `json:"retry_after_seconds,omitempty"`
}

type URNetworkCredentialsResponse struct {
	NetworkID     string `json:"network_id"`
	NetworkName   string `json:"network_name"`
	Seedphrase    string `json:"seedphrase"`
	ByJWT         string `json:"by_jwt"`
	APIKey        string `json:"api_key"`
	ProxyURL      string `json:"proxy_url,omitempty"`
	ProxyClientID string `json:"proxy_client_id,omitempty"`
}

func (s *ControlPlaneService) urProxyToResponse(p *urnetwork.AccountSnapshot, healthy func(*node.NodeEntry) bool) *URNetworkProxyResponse {
	if p == nil || p.Proxy == nil {
		return nil
	}
	proxy := p.Proxy
	resp := &URNetworkProxyResponse{
		ClientID:            proxy.ClientID,
		Status:              proxy.Status,
		Description:         proxy.Description,
		LocationID:          proxy.LocationID,
		LocationName:        proxy.LocationName,
		LocationType:        proxy.LocationType,
		CountryCode:         proxy.CountryCode,
		PinnedProviderID:    proxy.PinnedProviderID,
		NodeHash:            proxy.NodeHash,
		ExitIPs:             p.ExitIPs,
		CreatedAt:           formatUnixNano(proxy.CreatedAtNs),
		AcceptedAt:          formatUnixNano(proxy.AcceptedAtNs),
		LastTestedAt:        formatUnixNano(proxy.LastTestedAtNs),
		LastTestOK:          proxy.LastTestOK,
		LastTestError:       proxy.LastTestError,
		ConsecutiveFailures: proxy.ConsecutiveFailures,
	}
	if resp.ExitIPs == nil {
		resp.ExitIPs = []urnetwork.ExitObservation{}
	}
	if s.Pool != nil && proxy.NodeHash != "" {
		if h, err := node.ParseHex(proxy.NodeHash); err == nil {
			if entry, ok := s.Pool.GetEntry(h); ok && entry != nil {
				resp.NodeInPool = true
				resp.NodeHealthy = healthy != nil && healthy(entry)
				resp.NodeCircuitOpen = entry.IsCircuitOpen()
				if ip := entry.GetEgressIP(); ip.IsValid() {
					resp.NodeEgressIP = ip.String()
				}
				resp.NodeLastError = entry.GetLastError()
			}
		}
	}
	return resp
}

func (s *ControlPlaneService) urAccountToResponse(snap urnetwork.AccountSnapshot, healthy func(*node.NodeEntry) bool) URNetworkAccountResponse {
	a := snap.Account
	resp := URNetworkAccountResponse{
		NetworkID:              a.NetworkID,
		NetworkName:            a.NetworkName,
		Enabled:                a.Enabled,
		Status:                 a.Status,
		LastError:              a.LastError,
		CreatedAt:              formatUnixNano(a.CreatedAtNs),
		UpdatedAt:              formatUnixNano(a.UpdatedAtNs),
		LastLoginAt:            formatUnixNano(a.LastLoginAtNs),
		LastQuotaAt:            formatUnixNano(a.LastQuotaAtNs),
		QuotaStartBytes:        a.QuotaStartBytes,
		QuotaBalanceBytes:      a.QuotaBalanceBytes,
		QuotaOpenTransferBytes: a.QuotaOpenTransferBytes,
		QuotaResetAt:           formatUnixNano(a.QuotaResetAtNs),
		PlanLabel:              a.PlanLabel,
		HasSeedphrase:          a.Seedphrase != "",
		HasJWT:                 a.ByJWT != "",
		HasAPIKey:              a.APIKey != "",
	}
	resp.Proxy = s.urProxyToResponse(&snap, healthy)
	return resp
}

func (s *ControlPlaneService) ListURAccounts() ([]URNetworkAccountResponse, error) {
	mgr, err := s.urManager()
	if err != nil {
		return nil, err
	}
	var healthy func(*node.NodeEntry) bool
	if s.Pool != nil {
		healthy = s.Pool.MakeHealthyAndEnabledEvaluator()
	}
	snaps := mgr.AccountSnapshots()
	out := make([]URNetworkAccountResponse, 0, len(snaps))
	for i := range snaps {
		out = append(out, s.urAccountToResponse(snaps[i], healthy))
	}
	return out, nil
}

func (s *ControlPlaneService) CreateURAccounts(ctx context.Context, count int) (*URNetworkCreateAccountsResponse, error) {
	mgr, err := s.urManager()
	if err != nil {
		return nil, err
	}
	if count < 1 || count > 100 {
		return nil, invalidArg("count: must be between 1 and 100")
	}
	result, err := mgr.CreateAccounts(ctx, count)
	if err != nil {
		return nil, internal("create urnetwork accounts", err)
	}
	var healthy func(*node.NodeEntry) bool
	if s.Pool != nil {
		healthy = s.Pool.MakeHealthyAndEnabledEvaluator()
	}
	resp := &URNetworkCreateAccountsResponse{
		Requested:         result.Requested,
		Created:           make([]URNetworkAccountResponse, 0, len(result.Created)),
		Error:             result.ErrorMessage,
		RetryAfterSeconds: result.RetryAfterSeconds,
	}
	for _, acct := range result.Created {
		snap := urnetwork.AccountSnapshot{Account: acct}
		if cur, ok := mgr.GetAccountSnapshot(acct.NetworkID); ok {
			snap = cur
		}
		resp.Created = append(resp.Created, s.urAccountToResponse(snap, healthy))
	}
	if len(resp.Created) == 0 && resp.Error != "" {
		code := "UPSTREAM"
		lower := strings.ToLower(resp.Error)
		if resp.RetryAfterSeconds > 0 || strings.Contains(lower, "限流") || strings.Contains(lower, "rate") || strings.Contains(lower, "too many") {
			code = "RATE_LIMITED"
		}
		return nil, &ServiceError{Code: code, Message: resp.Error}
	}
	return resp, nil
}

func (s *ControlPlaneService) DeleteURAccount(ctx context.Context, networkID string) error {
	mgr, err := s.urManager()
	if err != nil {
		return err
	}
	if err := mgr.DeleteAccount(ctx, networkID); err != nil {
		if errors.Is(err, urnetwork.ErrAccountNotFound) {
			return notFound("urnetwork account not found")
		}
		return internal("delete urnetwork account", err)
	}
	return nil
}

func (s *ControlPlaneService) GetURCredentials(networkID string) (*URNetworkCredentialsResponse, error) {
	mgr, err := s.urManager()
	if err != nil {
		return nil, err
	}
	snap, ok := mgr.GetAccountSnapshot(networkID)
	if !ok {
		return nil, notFound("urnetwork account not found")
	}
	resp := &URNetworkCredentialsResponse{
		NetworkID:   snap.Account.NetworkID,
		NetworkName: snap.Account.NetworkName,
		Seedphrase:  snap.Account.Seedphrase,
		ByJWT:       snap.Account.ByJWT,
		APIKey:      snap.Account.APIKey,
	}
	if snap.Proxy != nil {
		resp.ProxyURL = snap.Proxy.HTTPSProxyURL
		resp.ProxyClientID = snap.Proxy.ClientID
	}
	return resp, nil
}

func (s *ControlPlaneService) TriggerURAccountAction(networkID, action string) error {
	mgr, err := s.urManager()
	if err != nil {
		return err
	}
	switch action {
	case "rotate", "test", "refresh_login":
	default:
		return invalidArg(fmt.Sprintf("action: must be one of rotate, test, refresh_login (got %q)", action))
	}
	if err := mgr.TriggerAction(networkID, action); err != nil {
		if errors.Is(err, urnetwork.ErrAccountNotFound) {
			return notFound("urnetwork account not found")
		}
		return internal("trigger urnetwork action", err)
	}
	return nil
}

func (s *ControlPlaneService) FindURLocations(ctx context.Context, query string) ([]urnetwork.ProviderLocation, error) {
	mgr, err := s.urManager()
	if err != nil {
		return nil, err
	}
	locs, err := mgr.FindLocations(ctx, query)
	if err != nil {
		return nil, &ServiceError{Code: "UPSTREAM", Message: "查询 URnetwork 位置失败: " + err.Error(), Err: err}
	}
	if locs == nil {
		locs = []urnetwork.ProviderLocation{}
	}
	return locs, nil
}
