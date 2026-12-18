package urnetwork

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Resinat/Resin/internal/model"
	"github.com/Resinat/Resin/internal/node"
)

var ErrProxyNotFound = errors.New("urnetwork proxy not found")

type createRateLimiter struct {
	mu     sync.Mutex
	times  []time.Time
	limit  int
	window time.Duration
}

func newCreateRateLimiter(limit int) *createRateLimiter {
	if limit <= 0 {
		limit = 5
	}
	return &createRateLimiter{limit: limit, window: time.Minute}
}

// wait reserves a create-proxy slot, respecting the free plan's 5/min limit.
// The slot is reserved before the API call because refused creates also count
// toward the minute.
func (l *createRateLimiter) wait(ctx context.Context) error {
	for {
		l.mu.Lock()
		now := time.Now()
		cutoff := now.Add(-l.window)
		kept := l.times[:0]
		for _, t := range l.times {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		l.times = kept
		if len(l.times) < l.limit {
			l.times = append(l.times, now)
			l.mu.Unlock()
			return nil
		}
		wait := l.times[0].Add(l.window).Sub(now) + 500*time.Millisecond
		l.mu.Unlock()
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func transientBackoff(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	if attempt > 10 {
		attempt = 10
	}
	return time.Duration(attempt) * 2 * time.Second
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func providerLabel(p *ProviderCandidate) string {
	if p == nil {
		return ""
	}
	parts := []string{}
	if p.Location.City != "" {
		parts = append(parts, p.Location.City)
	}
	if p.Location.Region != "" && p.Location.Region != p.Location.City {
		parts = append(parts, p.Location.Region)
	}
	if p.Location.Country != "" {
		parts = append(parts, p.Location.Country)
	}
	loc := strings.Join(parts, "/")
	if loc == "" {
		loc = "未知位置"
	}
	return fmt.Sprintf("%s(tier=%d, ~%.1f Mbps)", loc, p.Tier, float64(p.EstimatedBytesPerSec)*8/1e6)
}

func (m *Manager) getLimiter(networkID string) *createRateLimiter {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.limiters[networkID]
	if l == nil {
		l = newCreateRateLimiter(5)
		m.limiters[networkID] = l
	}
	return l
}

func marshalExitIPs(obs []ExitObservation) string {
	if len(obs) == 0 {
		return "[]"
	}
	raw, err := json.Marshal(obs)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

// addProxyRecord persists a new proxy row and makes it the active proxy of its
// account. It refuses to add a second active proxy for the same account.
func (m *Manager) addProxyRecord(p *model.URNetworkProxy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.accounts[p.NetworkID]; !ok {
		return ErrAccountNotFound
	}
	if p.ReplacedAtNs == 0 {
		if existing := m.activeByAccount[p.NetworkID]; existing != "" && existing != p.ClientID {
			return fmt.Errorf("账号 %s 已有活跃代理 (%s)", p.NetworkID, shortClientID(existing))
		}
	}
	if err := m.engine.UpsertURNetworkProxy(*p); err != nil {
		return err
	}
	cp := *p
	m.proxies[p.ClientID] = &cp
	if cp.ReplacedAtNs == 0 {
		m.activeByAccount[p.NetworkID] = p.ClientID
	}
	return nil
}

func (m *Manager) updateProxy(clientID string, fn func(p *model.URNetworkProxy)) (*model.URNetworkProxy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.proxies[clientID]
	if !ok {
		return nil, ErrProxyNotFound
	}
	next := *p
	fn(&next)
	if err := m.engine.UpsertURNetworkProxy(next); err != nil {
		return nil, err
	}
	*p = next
	if next.ReplacedAtNs > 0 {
		if m.activeByAccount[next.NetworkID] == clientID {
			delete(m.activeByAccount, next.NetworkID)
		}
	} else {
		m.activeByAccount[next.NetworkID] = clientID
	}
	cp := next
	return &cp, nil
}

func (m *Manager) applyProxySuccess(clientID string, res CheckResult, testedAt int64) error {
	raw := marshalExitIPs(res.Observations)
	_, err := m.updateProxy(clientID, func(p *model.URNetworkProxy) {
		p.Status = ProxyStatusActive
		p.AcceptedAtNs = testedAt
		p.LastTestedAtNs = testedAt
		p.LastTestOK = true
		p.LastTestError = ""
		p.ConsecutiveFailures = 0
		p.ExitIPsJSON = raw
	})
	return err
}

func (m *Manager) applyProxyFailure(clientID, failMsg string, failures int, testedAt int64, obs []ExitObservation) {
	raw := marshalExitIPs(obs)
	_, _ = m.updateProxy(clientID, func(p *model.URNetworkProxy) {
		p.LastTestedAtNs = testedAt
		p.LastTestOK = false
		p.LastTestError = failMsg
		p.ConsecutiveFailures = failures
		if len(obs) > 0 {
			p.ExitIPsJSON = raw
		}
	})
}

func (m *Manager) resinNodeCircuitOpen(p *model.URNetworkProxy) bool {
	if m.pool == nil || p == nil || p.NodeHash == "" {
		return false
	}
	h, err := node.ParseHex(p.NodeHash)
	if err != nil {
		return false
	}
	entry, ok := m.pool.GetEntry(h)
	if !ok {
		return false
	}
	return entry.IsCircuitOpen() || (!entry.HasOutbound() && entry.GetLastError() != "")
}

// triggerResinNodeProbe asks Resin's probe manager to immediately probe the
// node so a successful probe clears its circuit breaker without waiting for
// the hourly default probe interval.
func (m *Manager) triggerResinNodeProbe(p *model.URNetworkProxy) {
	if m.probeMgr == nil || m.pool == nil || p == nil || p.NodeHash == "" {
		return
	}
	h, err := node.ParseHex(p.NodeHash)
	if err != nil {
		return
	}
	if _, ok := m.pool.GetEntry(h); !ok {
		return
	}
	m.probeMgr.TriggerImmediateEgressProbe(h)
	m.probeMgr.TriggerImmediateLatencyProbe(h)
}

func (m *Manager) clearRemoteProxies(ctx context.Context, client *APIClient, networkID string) error {
	return m.withAuth(ctx, client, networkID, func(token string) error {
		proxies, err := client.ListProxies(ctx, token)
		if err != nil {
			return err
		}
		if len(proxies) == 0 {
			return nil
		}
		ids := make([]string, 0, len(proxies))
		for _, p := range proxies {
			ids = append(ids, p.ClientID)
		}
		return client.RemoveClients(ctx, token, ids)
	})
}

func (m *Manager) removeRemoteProxy(ctx context.Context, client *APIClient, networkID, clientID string) error {
	return m.withAuth(ctx, client, networkID, func(token string) error {
		return client.RemoveClients(ctx, token, []string{clientID})
	})
}

func (m *Manager) accountLastError(networkID string) string {
	acct := m.getAccountCopy(networkID)
	if acct == nil {
		return ""
	}
	return acct.LastError
}

// nextPinnedProvider pops the next untried provider for locationID. It pages
// FindProviders2 with exclude_client_ids and sorts candidates by tier (asc)
// then estimated bandwidth (desc). exhausted=true means no untried provider
// remains for the location.
func (m *Manager) nextPinnedProvider(
	ctx context.Context,
	client *APIClient,
	acct *model.URNetworkAccount,
	locationID string,
	seen map[string]bool,
	tried map[string]bool,
	pool *[]ProviderCandidate,
) (*ProviderCandidate, bool, error) {
	sortPool := func() {
		sort.SliceStable(*pool, func(i, j int) bool {
			a, b := (*pool)[i], (*pool)[j]
			if a.Tier != b.Tier {
				return a.Tier < b.Tier
			}
			if a.EstimatedBytesPerSec != b.EstimatedBytesPerSec {
				return a.EstimatedBytesPerSec > b.EstimatedBytesPerSec
			}
			return a.ClientID < b.ClientID
		})
	}
	for {
		if len(*pool) > 0 {
			cand := (*pool)[0]
			*pool = (*pool)[1:]
			if cand.ClientID == "" || tried[cand.ClientID] {
				continue
			}
			tried[cand.ClientID] = true
			return &cand, false, nil
		}
		exclude := make([]string, 0, len(seen))
		for id := range seen {
			exclude = append(exclude, id)
		}
		var page []ProviderCandidate
		if err := m.withAuth(ctx, client, acct.NetworkID, func(token string) error {
			var err error
			page, err = client.FindProviders2(ctx, token, locationID, exclude)
			return err
		}); err != nil {
			return nil, false, err
		}
		added := 0
		for _, c := range page {
			if c.ClientID == "" || seen[c.ClientID] {
				continue
			}
			seen[c.ClientID] = true
			*pool = append(*pool, c)
			added++
		}
		sortPool()
		if added == 0 && len(*pool) == 0 {
			return nil, true, nil
		}
	}
}

// rotateUntilUsable deletes any existing remote proxy for the account and
// creates + tests new HTTPS proxies until one passes the reachability/IDC
// check, or the context stops, or MaxAttemptsPerRotation is reached.
func (m *Manager) rotateUntilUsable(ctx context.Context, client *APIClient, checker ProxyChecker, networkID string) error {
	acct := m.getAccountCopy(networkID)
	if acct == nil {
		return ErrAccountNotFound
	}
	if !m.accountStillActive(networkID) {
		return nil
	}
	if _, err := m.updateAccount(networkID, -1, func(a *model.URNetworkAccount) {
		a.Status = AccountStatusRotating
	}); err != nil && !errors.Is(err, ErrAccountNotFound) {
		return err
	}
	limiter := m.getLimiter(networkID)
	startCfg := m.Config()
	startLocation := startCfg.LocationName
	if startLocation == "" {
		startLocation = "Best available"
	}
	m.logf("[URnetwork] [%s] 开始轮换代理: 区域=%s(%s) pin_provider=%t", acct.NetworkName, startLocation, startCfg.LocationType, startCfg.PinProvider)

	seen := map[string]bool{}
	tried := map[string]bool{}
	var providerPool []ProviderCandidate
	pinFallback := false
	attempts := 0
	transient := 0
	var lastQuotaCheck time.Time

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !m.accountStillActive(networkID) {
			return nil
		}
		cfg := m.Config()
		if !cfg.Enabled {
			return nil
		}
		if cfg.MaxAttemptsPerRotation > 0 && attempts >= cfg.MaxAttemptsPerRotation {
			err := fmt.Errorf("达到单次轮换最大尝试次数 %d（最后一次: %s）", cfg.MaxAttemptsPerRotation, m.accountLastError(networkID))
			m.setAccountStatus(networkID, AccountStatusError, err.Error(), 60*time.Second)
			return err
		}
		acct = m.getAccountCopy(networkID)
		if acct == nil {
			return nil
		}

		// A free account can hold only one active hosted proxy. Clear any
		// leftover proxy (our replaced one or a stale one) before creating.
		if err := m.clearRemoteProxies(ctx, client, networkID); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if IsUnauthorized(err) {
				if loginErr := m.relogin(ctx, client, networkID, true); loginErr == nil {
					continue
				}
			}
			m.setAccountLastError(networkID, "清理远端代理失败: "+err.Error())
			transient++
			if err := sleepCtx(ctx, transientBackoff(transient)); err != nil {
				return err
			}
			continue
		}

		spec := ProxyLocationSpec{}
		pinProviderID := ""
		pinLabel := ""
		if cfg.LocationID != "" {
			if cfg.PinProvider && !pinFallback {
				prov, exhausted, err := m.nextPinnedProvider(ctx, client, acct, cfg.LocationID, seen, tried, &providerPool)
				if err != nil {
					if ctx.Err() != nil {
						return ctx.Err()
					}
					m.setAccountLastError(networkID, "枚举区域提供商失败: "+err.Error())
					transient++
					if err := sleepCtx(ctx, transientBackoff(transient)); err != nil {
						return err
					}
					continue
				}
				if exhausted {
					pinFallback = true
					m.logf("[URnetwork] [%s] 区域 %s 的提供商已枚举完（已尝试 %d 个），回退为区域自动分配（不再钉住单一提供商）", acct.NetworkName, cfg.LocationName, len(tried))
				} else if prov != nil {
					spec.ProviderClientID = prov.ClientID
					pinProviderID = prov.ClientID
					pinLabel = fmt.Sprintf("（钉住 %s，provider=%s）", providerLabel(prov), shortClientID(prov.ClientID))
					m.logf("[URnetwork] [%s] 第 %d 次选择提供商: %s provider=%s", acct.NetworkName, attempts+1, providerLabel(prov), shortClientID(prov.ClientID))
				}
			}
			if spec.ProviderClientID == "" {
				spec.LocationID = cfg.LocationID
			}
		} else {
			spec.BestAvailable = true
		}

		if err := limiter.wait(ctx); err != nil {
			return err
		}
		desc := fmt.Sprintf("resin-ur-%s-a%d", acct.NetworkName, attempts+1)
		var created *CreateProxyResult
		err := m.withAuth(ctx, client, networkID, func(token string) error {
			res, e := client.CreateProxy(ctx, token, desc, spec)
			if e != nil {
				return e
			}
			created = res
			return nil
		})
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var pcErr *ProxyCreateError
			if errors.As(err, &pcErr) {
				switch {
				case pcErr.IsRateLimit():
					m.setAccountLastError(networkID, "触发创建频率限制，等待重试: "+pcErr.Message)
					if err := sleepCtx(ctx, 61*time.Second); err != nil {
						return err
					}
					continue
				case pcErr.IsActiveProxyLimit():
					m.setAccountLastError(networkID, "活跃代理名额未释放，稍后重试: "+pcErr.Message)
					if err := sleepCtx(ctx, time.Second); err != nil {
						return err
					}
					continue
				default:
					if pinProviderID != "" {
						attempts++
						msg := fmt.Sprintf("钉住提供商 provider=%s 创建代理失败，尝试下一提供商: %s", shortClientID(pinProviderID), pcErr.Error())
						m.setAccountLastError(networkID, msg)
						m.logf("[URnetwork] [%s] %s", acct.NetworkName, msg)
						continue
					}
					msg := "创建代理失败: " + pcErr.Error()
					m.setAccountStatus(networkID, AccountStatusError, msg, 60*time.Second)
					return errors.New(msg)
				}
			}
			if IsUnauthorized(err) {
				if loginErr := m.relogin(ctx, client, networkID, true); loginErr != nil {
					msg := "登录失效: " + loginErr.Error()
					m.setAccountStatus(networkID, AccountStatusError, msg, 60*time.Second)
					return errors.New(msg)
				}
				continue
			}
			if ra := RetryAfterSeconds(err); ra > 0 {
				if err := sleepCtx(ctx, time.Duration(ra)*time.Second); err != nil {
					return err
				}
				continue
			}
			transient++
			m.setAccountLastError(networkID, "创建代理请求失败: "+err.Error())
			if err := sleepCtx(ctx, transientBackoff(transient)); err != nil {
				return err
			}
			continue
		}
		transient = 0
		attempts++

		if !m.accountStillActive(networkID) {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = client.RemoveClients(cleanupCtx, firstNonEmpty(acct.APIKey, acct.ByJWT), []string{created.ClientID})
			cancel()
			return nil
		}

		now := time.Now().UnixNano()
		proxy := &model.URNetworkProxy{
			ClientID:         created.ClientID,
			NetworkID:        networkID,
			HTTPSProxyURL:    created.HTTPSProxyURL,
			HTTPProxyURL:     created.HTTPProxyURL,
			ProxyHost:        created.ProxyHost,
			HTTPSProxyPort:   created.HTTPSProxyPort,
			AuthToken:        created.AuthToken,
			Description:      desc,
			LocationID:       cfg.LocationID,
			LocationName:     cfg.LocationName,
			LocationType:     cfg.LocationType,
			CountryCode:      cfg.CountryCode,
			PinnedProviderID: pinProviderID,
			ExitIPsJSON:      "[]",
			Status:           ProxyStatusTesting,
			CreatedAtNs:      now,
		}
		if cfg.LocationID == "" {
			proxy.LocationName = "Best available"
		}
		line := proxyLine(acct.NetworkName, proxy)
		proxy.NodeHash = proxyLineNodeHash(line)
		if err := m.addProxyRecord(proxy); err != nil {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = client.RemoveClients(cleanupCtx, firstNonEmpty(acct.APIKey, acct.ByJWT), []string{created.ClientID})
			cancel()
			if errors.Is(err, ErrAccountNotFound) {
				return nil
			}
			return err
		}
		m.setAccountLastError(networkID, "")
		m.logf("[URnetwork] [%s] 第 %d 次创建 HTTPS 代理 %s%s，开始检测出口（residential/IDC）…", acct.NetworkName, attempts, shortClientID(created.ClientID), pinLabel)

		res := checker.CheckProxyURL(ctx, created.HTTPSProxyURL)
		testedAt := time.Now().UnixNano()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if res.Acceptable() {
			if !m.accountStillActive(networkID) {
				cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				_ = client.RemoveClients(cleanupCtx, firstNonEmpty(acct.APIKey, acct.ByJWT), []string{created.ClientID})
				cancel()
				return nil
			}
			if err := m.applyProxySuccess(created.ClientID, res, testedAt); err != nil {
				return err
			}
			m.clearAccountError(networkID, AccountStatusActive)
			if err := m.syncSubscription(); err != nil {
				m.logf("[URnetwork] 更新托管订阅失败: %v", err)
			}
			m.logf("[URnetwork] [%s] 第 %d 次代理通过 residential/可用性检测%s: %s; %s", acct.NetworkName, attempts, pinLabel, summarizeExitIPs(res.Observations), summarizeIppure(res.Ippure))
			return nil
		}

		failMsg := res.Summary()
		m.applyProxyFailure(created.ClientID, failMsg, 1, testedAt, res.Observations)
		_, _ = m.updateProxy(created.ClientID, func(p *model.URNetworkProxy) {
			p.Status = ProxyStatusRejected
			p.ReplacedAtNs = testedAt
		})
		if rmErr := m.removeRemoteProxy(ctx, client, networkID, created.ClientID); rmErr != nil && ctx.Err() == nil {
			m.logf("[URnetwork] [%s] 删除未通过代理失败（下次清理）: %v", acct.NetworkName, rmErr)
		}
		m.setAccountLastError(networkID, fmt.Sprintf("第 %d 次出口检测未通过: %s", attempts, failMsg))
		m.logf("[URnetwork] [%s] 第 %d 次出口检测未通过%s: %s; %s", acct.NetworkName, attempts, pinLabel, failMsg, summarizeIppure(res.Ippure))

		// Stop rotating if the daily allowance is exhausted; a fresh proxy
		// cannot pass the exit check without quota.
		if lastQuotaCheck.IsZero() || time.Since(lastQuotaCheck) >= 15*time.Second {
			lastQuotaCheck = time.Now()
			if qErr := m.refreshQuota(ctx, client, networkID); qErr == nil {
				if cur := m.getAccountCopy(networkID); cur != nil && cur.Status == AccountStatusQuotaExhausted {
					_ = m.syncSubscription()
					return nil
				}
			}
		}
	}
}
