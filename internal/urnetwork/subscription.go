package urnetwork

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Resinat/Resin/internal/model"
	"github.com/Resinat/Resin/internal/node"
	"github.com/Resinat/Resin/internal/subscription"
)

const (
	// ManagedSubscriptionID is the fixed ID of the local subscription owned by
	// the URnetwork manager. The service layer blocks user edits/deletion on it.
	ManagedSubscriptionID = "a7f5c2e0-6d3b-4f0e-9a6d-6c1e2f3b4a5c"
	// ManagedSubscriptionName is the display name shown in the subscriptions page.
	ManagedSubscriptionName = "URnetwork"

	managedSubscriptionInterval = 24 * time.Hour
)

func emptySubscriptionContent() string { return `{"outbounds":[]}` }

func sanitizeTagPart(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "account"
	}
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}

func shortClientID(clientID string) string {
	id := strings.TrimSpace(clientID)
	if len(id) > 8 {
		id = id[:8]
	}
	if id == "" {
		return "proxy"
	}
	return id
}

func proxyTag(networkName, clientID string) string {
	return fmt.Sprintf("UR-%s-%s", sanitizeTagPart(networkName), shortClientID(clientID))
}

// proxyLine returns the local-subscription URI line for a proxy. The fragment
// carries a non-secret tag so the parser does not use the token-bearing host as
// the node tag (which would leak the proxy credential into node lists/logs).
func proxyLine(networkName string, p *model.URNetworkProxy) string {
	if p == nil {
		return ""
	}
	base := strings.TrimSpace(p.HTTPSProxyURL)
	if base == "" {
		return ""
	}
	if i := strings.IndexByte(base, '#'); i >= 0 {
		base = base[:i]
	}
	return base + "#" + url.QueryEscape(proxyTag(networkName, p.ClientID))
}

func proxyLineNodeHash(line string) string {
	parsed, err := subscription.ParseGeneralSubscription([]byte(line))
	if err != nil || len(parsed) == 0 {
		return ""
	}
	return node.HashFromRawOptions(parsed[0].RawOptions).Hex()
}

func (m *Manager) sortedAccountIDsLocked() []string {
	ids := make([]string, 0, len(m.accounts))
	for id := range m.accounts {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := m.accounts[ids[i]], m.accounts[ids[j]]
		if a.CreatedAtNs != b.CreatedAtNs {
			return a.CreatedAtNs < b.CreatedAtNs
		}
		return a.NetworkID < b.NetworkID
	})
	return ids
}

func (m *Manager) activeProxyLocked(networkID string) *model.URNetworkProxy {
	clientID := m.activeByAccount[networkID]
	if clientID == "" {
		return nil
	}
	return m.proxies[clientID]
}

func (m *Manager) proxyIncluded(a *model.URNetworkAccount, p *model.URNetworkProxy) bool {
	if a == nil || p == nil {
		return false
	}
	if !a.Enabled || a.Status == AccountStatusQuotaExhausted {
		return false
	}
	return p.Status == ProxyStatusActive && p.AcceptedAtNs > 0 && p.ReplacedAtNs == 0
}

// buildSubscriptionContent builds the local subscription text from all active
// accepted proxies whose accounts are enabled and not quota-exhausted.
func (m *Manager) buildSubscriptionContent() string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var lines []string
	for _, id := range m.sortedAccountIDsLocked() {
		a := m.accounts[id]
		if a == nil {
			continue
		}
		p := m.activeProxyLocked(id)
		if !m.proxyIncluded(a, p) {
			continue
		}
		if line := proxyLine(a.NetworkName, p); line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return emptySubscriptionContent()
	}
	return strings.Join(lines, "\n") + "\n"
}

func (m *Manager) canonicalManagedSubscription(createdAtNs int64, content string, nowNs int64) model.Subscription {
	if createdAtNs <= 0 {
		createdAtNs = nowNs
	}
	return model.Subscription{
		ID:                        ManagedSubscriptionID,
		Name:                      ManagedSubscriptionName,
		SourceType:                subscription.SourceTypeLocal,
		URL:                       "",
		Content:                   content,
		UpdateIntervalNs:          int64(managedSubscriptionInterval),
		Enabled:                   true,
		DefaultRoutingDisabled:    false,
		Ephemeral:                 false,
		IncrementalAliveNodes:     false,
		ChainProxy:                false,
		ChainRelay:                false,
		EphemeralNodeEvictDelayNs: int64(72 * time.Hour),
		CreatedAtNs:               createdAtNs,
		UpdatedAtNs:               nowNs,
	}
}

// ensureManagedSubscriptionRow upserts the managed subscription in state.db
// with content derived from the persisted active proxies. Used during startup
// before bootstrapTopology reads subscriptions.
func (m *Manager) ensureManagedSubscriptionRow() error {
	content := m.buildSubscriptionContent()
	now := time.Now().UnixNano()
	created := int64(0)
	if subs, err := m.engine.ListSubscriptions(); err == nil {
		for _, s := range subs {
			if s.ID == ManagedSubscriptionID {
				if s.CreatedAtNs > 0 {
					created = s.CreatedAtNs
				}
				break
			}
		}
	}
	ms := m.canonicalManagedSubscription(created, content, now)
	return m.engine.UpsertSubscription(ms)
}

// syncSubscription persists and applies the managed subscription content to
// the global node pool via the existing subscription scheduler.
func (m *Manager) syncSubscription() error {
	m.subMu.Lock()
	defer m.subMu.Unlock()

	content := m.buildSubscriptionContent()
	now := time.Now().UnixNano()
	sub := m.subMgr.Lookup(ManagedSubscriptionID)
	if sub == nil {
		created := int64(0)
		if subs, err := m.engine.ListSubscriptions(); err == nil {
			for _, s := range subs {
				if s.ID == ManagedSubscriptionID {
					created = s.CreatedAtNs
					break
				}
			}
		}
		ms := m.canonicalManagedSubscription(created, content, now)
		if err := m.engine.UpsertSubscription(ms); err != nil {
			return fmt.Errorf("persist managed subscription: %w", err)
		}
		sub = subscription.NewSubscription(ms.ID, ms.Name, ms.URL, ms.Enabled, ms.Ephemeral)
		sub.SetFetchConfig(ms.URL, ms.UpdateIntervalNs)
		sub.SetSourceType(ms.SourceType)
		sub.SetContent(ms.Content)
		sub.SetIncrementalAliveNodes(ms.IncrementalAliveNodes)
		sub.SetDefaultRoutingDisabled(ms.DefaultRoutingDisabled)
		sub.SetChainConfig(ms.ChainProxy, ms.ChainRelay)
		sub.SetEphemeralNodeEvictDelayNs(ms.EphemeralNodeEvictDelayNs)
		sub.CreatedAtNs = ms.CreatedAtNs
		sub.UpdatedAtNs = now
		m.subMgr.Register(sub)
	} else {
		if sub.Content() == content {
			return nil
		}
		ms := model.Subscription{
			ID:                        ManagedSubscriptionID,
			Name:                      ManagedSubscriptionName,
			SourceType:                subscription.SourceTypeLocal,
			URL:                       "",
			Content:                   content,
			UpdateIntervalNs:          int64(managedSubscriptionInterval),
			Enabled:                   true,
			DefaultRoutingDisabled:    false,
			Ephemeral:                 false,
			IncrementalAliveNodes:     false,
			ChainProxy:                false,
			ChainRelay:                false,
			EphemeralNodeEvictDelayNs: int64(72 * time.Hour),
			CreatedAtNs:               sub.CreatedAtNs,
			UpdatedAtNs:               now,
		}
		if err := m.engine.UpsertSubscription(ms); err != nil {
			return fmt.Errorf("persist managed subscription: %w", err)
		}
		sub.SetContent(content)
		sub.UpdatedAtNs = now
	}
	if m.scheduler != nil {
		m.scheduler.UpdateSubscription(sub)
	}
	return nil
}
