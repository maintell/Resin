package urnetwork

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/Resinat/Resin/internal/model"
	"github.com/Resinat/Resin/internal/probe"
	"github.com/Resinat/Resin/internal/scanloop"
	"github.com/Resinat/Resin/internal/state"
	"github.com/Resinat/Resin/internal/topology"
)

const (
	AccountStatusActive         = "active"
	AccountStatusRotating       = "rotating"
	AccountStatusQuotaExhausted = "quota_exhausted"
	AccountStatusError          = "error"
)

const (
	ProxyStatusTesting  = "testing"
	ProxyStatusActive   = "active"
	ProxyStatusReplaced = "replaced"
	ProxyStatusRejected = "rejected"
)

var ErrAccountNotFound = errors.New("urnetwork account not found")

// ProxyChecker is the exit reachability/IDC check used by the manager.
type ProxyChecker interface {
	CheckProxyURL(ctx context.Context, rawURL string) CheckResult
}

type Deps struct {
	Engine    *state.StateEngine
	SubMgr    *topology.SubscriptionManager
	Pool      *topology.GlobalNodePool
	Scheduler *topology.SubscriptionScheduler
	ProbeMgr  *probe.ProbeManager
	Logger    *log.Logger
	// APIBaseURL optionally overrides the URnetwork Operator API endpoint.
	APIBaseURL string
	// Checker optionally overrides the exit reachability/IDC checker.
	Checker ProxyChecker
}

// AccountSnapshot is a copy of one account plus its current (non-replaced)
// proxy and parsed exit observations.
type AccountSnapshot struct {
	Account model.URNetworkAccount
	Proxy   *model.URNetworkProxy
	ExitIPs []ExitObservation
}

type CreateAccountsResult struct {
	Requested         int
	Created           []model.URNetworkAccount
	ErrorMessage      string
	RetryAfterSeconds int
}

type Manager struct {
	engine    *state.StateEngine
	subMgr    *topology.SubscriptionManager
	pool      *topology.GlobalNodePool
	scheduler *topology.SubscriptionScheduler
	probeMgr  *probe.ProbeManager
	logger    *log.Logger

	workerCtx context.Context
	cancel    context.CancelFunc
	stopCh    chan struct{}
	stopOnce  sync.Once
	wg        sync.WaitGroup

	mu              sync.RWMutex
	cfg             Config
	accounts        map[string]*model.URNetworkAccount
	proxies         map[string]*model.URNetworkProxy
	activeByAccount map[string]string
	inFlight        map[string]bool
	pending         map[string]bool
	forceRotate     map[string]bool
	forceTest       map[string]bool
	forceLogin      map[string]bool
	retryAfter      map[string]int64
	limiters        map[string]*createRateLimiter
	stopped         bool

	clientMu  sync.RWMutex
	client    *APIClient
	checkerMu sync.RWMutex
	checker   ProxyChecker
	// checkerFixed is set when Deps.Checker was supplied; config updates then
	// keep the injected checker instead of rebuilding the built-in one.
	checkerFixed bool

	createMu sync.Mutex
	subMu    sync.Mutex
}

func NewManager(deps Deps) (*Manager, error) {
	if deps.Engine == nil || deps.SubMgr == nil || deps.Pool == nil {
		return nil, errors.New("urnetwork manager: missing dependencies")
	}
	logger := deps.Logger
	if logger == nil {
		logger = log.Default()
	}

	cfg := DefaultConfig()
	rawCfg, err := deps.Engine.GetURNetworkSettings()
	if err != nil {
		return nil, fmt.Errorf("load ur_settings: %w", err)
	}
	if strings.TrimSpace(rawCfg) != "" {
		if err := json.Unmarshal([]byte(rawCfg), &cfg); err != nil {
			logger.Printf("[URnetwork] Warning: invalid persisted config, using defaults: %v", err)
			cfg = DefaultConfig()
		}
	}
	normCfg, err := cfg.NormalizeAndValidate()
	if err != nil {
		logger.Printf("[URnetwork] Warning: invalid persisted config (%v), using defaults", err)
		normCfg = DefaultConfig()
	}
	cfg = normCfg
	if strings.TrimSpace(rawCfg) == "" {
		if raw, err := json.Marshal(cfg); err == nil {
			_ = deps.Engine.SaveURNetworkSettings(string(raw), time.Now().UnixNano())
		}
	}

	client, err := NewAPIClient(cfg.SignupProxy)
	if err != nil {
		return nil, err
	}
	if base := strings.TrimRight(strings.TrimSpace(deps.APIBaseURL), "/"); base != "" {
		client.BaseURL = base
	}
	var checker ProxyChecker
	if deps.Checker != nil {
		checker = deps.Checker
	} else {
		checker, err = buildChecker(cfg)
		if err != nil {
			return nil, err
		}
	}

	accounts, err := deps.Engine.ListURNetworkAccounts()
	if err != nil {
		return nil, fmt.Errorf("load ur_accounts: %w", err)
	}
	proxies, err := deps.Engine.ListURNetworkProxies()
	if err != nil {
		return nil, fmt.Errorf("load ur_proxies: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{
		engine:          deps.Engine,
		subMgr:          deps.SubMgr,
		pool:            deps.Pool,
		scheduler:       deps.Scheduler,
		probeMgr:        deps.ProbeMgr,
		logger:          logger,
		workerCtx:       ctx,
		cancel:          cancel,
		stopCh:          make(chan struct{}),
		cfg:             cfg,
		accounts:        map[string]*model.URNetworkAccount{},
		proxies:         map[string]*model.URNetworkProxy{},
		activeByAccount: map[string]string{},
		inFlight:        map[string]bool{},
		pending:         map[string]bool{},
		forceRotate:     map[string]bool{},
		forceTest:       map[string]bool{},
		forceLogin:      map[string]bool{},
		retryAfter:      map[string]int64{},
		limiters:        map[string]*createRateLimiter{},
		client:          client,
		checker:         checker,
		checkerFixed:    deps.Checker != nil,
	}
	for i := range accounts {
		a := accounts[i]
		if a.Status == "" {
			a.Status = AccountStatusActive
		}
		cp := a
		m.accounts[a.NetworkID] = &cp
	}
	now := time.Now().UnixNano()
	for _, p := range proxies {
		cp := p
		m.proxies[cp.ClientID] = &cp
	}
	// Normalize non-replaced rows: exactly one active accepted proxy per account.
	for _, p := range m.proxies {
		if p.ReplacedAtNs != 0 {
			continue
		}
		if p.Status != ProxyStatusActive || p.AcceptedAtNs == 0 {
			p.Status = ProxyStatusRejected
			p.ReplacedAtNs = now
			_ = m.engine.UpsertURNetworkProxy(*p)
			continue
		}
		existingID := m.activeByAccount[p.NetworkID]
		if existingID == "" {
			m.activeByAccount[p.NetworkID] = p.ClientID
			continue
		}
		existing := m.proxies[existingID]
		keepNew := existing == nil || p.AcceptedAtNs > existing.AcceptedAtNs ||
			(p.AcceptedAtNs == existing.AcceptedAtNs && p.CreatedAtNs > existing.CreatedAtNs)
		if keepNew {
			if existing != nil {
				existing.Status = ProxyStatusReplaced
				existing.ReplacedAtNs = now
				_ = m.engine.UpsertURNetworkProxy(*existing)
			}
			m.activeByAccount[p.NetworkID] = p.ClientID
		} else {
			p.Status = ProxyStatusReplaced
			p.ReplacedAtNs = now
			_ = m.engine.UpsertURNetworkProxy(*p)
		}
	}
	// Account status normalization after active proxies are known.
	for id, a := range m.accounts {
		if a.Status == AccountStatusRotating && m.activeByAccount[id] != "" {
			a.Status = AccountStatusActive
			_ = m.engine.UpsertURNetworkAccount(*a)
		}
	}
	// Ensure node hashes and canonical managed subscription row for bootstrap.
	for _, p := range m.proxies {
		if p.ReplacedAtNs != 0 {
			continue
		}
		a := m.accounts[p.NetworkID]
		if a == nil {
			continue
		}
		line := proxyLine(a.NetworkName, p)
		hash := proxyLineNodeHash(line)
		if hash != "" && p.NodeHash != hash {
			p.NodeHash = hash
			_ = m.engine.UpsertURNetworkProxy(*p)
		}
	}
	if err := m.ensureManagedSubscriptionRow(); err != nil {
		return nil, fmt.Errorf("ensure managed subscription: %w", err)
	}
	return m, nil
}

func buildChecker(cfg Config) (*Checker, error) {
	return NewChecker(cfg.Probes, cfg.ProbeTimeout.Std(), cfg.checkerPolicy(), cfg.UseScamalytics)
}

func cloneConfig(c Config) Config {
	out := c
	out.IDCKeywords = append([]string(nil), c.IDCKeywords...)
	out.IDCASNs = append([]int(nil), c.IDCASNs...)
	return out
}

func (m *Manager) Config() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneConfig(m.cfg)
}

func (m *Manager) UpdateConfig(cfg Config) (Config, error) {
	norm, err := cfg.NormalizeAndValidate()
	if err != nil {
		return Config{}, err
	}
	var checker ProxyChecker
	if !m.checkerFixed {
		checker, err = buildChecker(norm)
		if err != nil {
			return Config{}, err
		}
	}
	if _, err := newHTTPClient(norm.SignupProxy, 40*time.Second); err != nil {
		return Config{}, fmt.Errorf("signup_proxy: %w", err)
	}
	raw, err := json.Marshal(norm)
	if err != nil {
		return Config{}, err
	}
	now := time.Now().UnixNano()
	m.mu.Lock()
	if err := m.engine.SaveURNetworkSettings(string(raw), now); err != nil {
		m.mu.Unlock()
		return Config{}, err
	}
	m.cfg = norm
	m.mu.Unlock()

	client := m.getClient()
	if err := client.SetSignupProxy(norm.SignupProxy, 40*time.Second); err != nil {
		m.logf("[URnetwork] 更新 signup_proxy 失败: %v", err)
	}
	if !m.checkerFixed {
		m.checkerMu.Lock()
		m.checker = checker
		m.checkerMu.Unlock()
	}
	m.logf("[URnetwork] 配置已更新: enabled=%t location=%q pin=%t test_interval=%s login_interval=%s quota_interval=%s",
		norm.Enabled, norm.LocationName, norm.PinProvider, norm.TestInterval.Std(), norm.LoginRefreshInterval.Std(), norm.QuotaRefreshInterval.Std())
	if norm.Enabled {
		m.triggerAll()
	}
	return cloneConfig(norm), nil
}

func (m *Manager) getClient() *APIClient {
	m.clientMu.RLock()
	defer m.clientMu.RUnlock()
	return m.client
}

func (m *Manager) getChecker() ProxyChecker {
	m.checkerMu.RLock()
	defer m.checkerMu.RUnlock()
	return m.checker
}

func (m *Manager) logf(format string, args ...any) {
	if m.logger != nil {
		m.logger.Printf(format, args...)
	}
}

// ---- Lifecycle ----

func (m *Manager) Start() {
	if err := m.syncSubscription(); err != nil {
		m.logf("[URnetwork] 初始化托管订阅失败: %v", err)
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		scanloop.Run(m.stopCh, scanloop.DefaultMinInterval, scanloop.DefaultJitterRange, m.tick)
	}()
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.tick()
	}()
	m.logf("[URnetwork] 管理器已启动: accounts=%d proxies=%d", m.accountCount(), m.proxyCount())
}

func (m *Manager) Stop() {
	m.stopOnce.Do(func() {
		m.mu.Lock()
		m.stopped = true
		close(m.stopCh)
		m.mu.Unlock()
		m.cancel()
	})
	m.wg.Wait()
}

func (m *Manager) accountCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.accounts)
}

func (m *Manager) proxyCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.proxies)
}

func (m *Manager) tick() {
	cfg := m.Config()
	if !cfg.Enabled {
		return
	}
	now := time.Now().UnixNano()
	m.mu.RLock()
	ids := make([]string, 0, len(m.accounts))
	for id := range m.accounts {
		ids = append(ids, id)
	}
	m.mu.RUnlock()
	for _, id := range ids {
		if m.accountDue(id, cfg, now) {
			m.triggerAccount(id)
		}
	}
}

func (m *Manager) triggerAll() {
	m.mu.RLock()
	ids := make([]string, 0, len(m.accounts))
	for id, a := range m.accounts {
		if a.Enabled {
			ids = append(ids, id)
		}
	}
	m.mu.RUnlock()
	for _, id := range ids {
		m.triggerAccount(id)
	}
}

func (m *Manager) accountDue(networkID string, cfg Config, now int64) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a := m.accounts[networkID]
	if a == nil || !a.Enabled {
		return false
	}
	if retryAt := m.retryAfter[networkID]; retryAt > 0 && now < retryAt {
		return false
	}
	if a.LastLoginAtNs == 0 || a.APIKey == "" || now-a.LastLoginAtNs >= int64(cfg.LoginRefreshInterval.Std()) {
		return true
	}
	if a.LastQuotaAtNs == 0 || now-a.LastQuotaAtNs >= int64(cfg.QuotaRefreshInterval.Std()) {
		return true
	}
	if a.Status == AccountStatusQuotaExhausted {
		return false
	}
	p := m.activeProxyLocked(networkID)
	if p == nil {
		return true
	}
	if p.Status != ProxyStatusActive || p.AcceptedAtNs == 0 || p.ReplacedAtNs != 0 {
		return true
	}
	if !m.proxyIncluded(a, p) {
		return true
	}
	if p.LastTestedAtNs == 0 || now-p.LastTestedAtNs >= int64(cfg.TestInterval.Std()) {
		return true
	}
	// Let Resin's own circuit breaker trigger an early re-test/rotation.
	if now-p.LastTestedAtNs >= int64(30*time.Second) && m.resinNodeCircuitOpen(p) {
		return true
	}
	return false
}

func (m *Manager) triggerAccount(networkID string) {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	if _, ok := m.accounts[networkID]; !ok {
		m.mu.Unlock()
		return
	}
	m.pending[networkID] = true
	if m.inFlight[networkID] {
		m.mu.Unlock()
		return
	}
	m.inFlight[networkID] = true
	m.wg.Add(1)
	m.mu.Unlock()
	go m.accountWorker(networkID)
}

func (m *Manager) accountWorker(networkID string) {
	defer m.wg.Done()
	for {
		m.mu.Lock()
		if m.stopped {
			delete(m.inFlight, networkID)
			m.mu.Unlock()
			return
		}
		if !m.pending[networkID] {
			delete(m.inFlight, networkID)
			m.mu.Unlock()
			return
		}
		delete(m.pending, networkID)
		m.mu.Unlock()
		m.processAccount(m.workerCtx, networkID)
	}
}

// TriggerAction asks the manager worker to run one of "rotate", "test" or
// "refresh_login" for an account asynchronously.
func (m *Manager) TriggerAction(networkID, action string) error {
	m.mu.Lock()
	if _, ok := m.accounts[networkID]; !ok {
		m.mu.Unlock()
		return ErrAccountNotFound
	}
	switch action {
	case "rotate":
		m.forceRotate[networkID] = true
	case "test":
		m.forceTest[networkID] = true
	case "refresh_login":
		m.forceLogin[networkID] = true
	default:
		m.mu.Unlock()
		return fmt.Errorf("未知操作 %q（可选 rotate/test/refresh_login）", action)
	}
	m.pending[networkID] = true
	launch := false
	if !m.stopped && !m.inFlight[networkID] {
		m.inFlight[networkID] = true
		m.wg.Add(1)
		launch = true
	}
	m.mu.Unlock()
	if launch {
		go m.accountWorker(networkID)
	}
	return nil
}

func (m *Manager) takeForces(networkID string) (rotate, test, login bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rotate = m.forceRotate[networkID]
	test = m.forceTest[networkID]
	login = m.forceLogin[networkID]
	delete(m.forceRotate, networkID)
	delete(m.forceTest, networkID)
	delete(m.forceLogin, networkID)
	return
}

// ---- Account snapshots ----

func parseExitIPs(raw string) []ExitObservation {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []ExitObservation
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

func (m *Manager) AccountSnapshots() []AccountSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ids := m.sortedAccountIDsLocked()
	out := make([]AccountSnapshot, 0, len(ids))
	for _, id := range ids {
		a := *m.accounts[id]
		snap := AccountSnapshot{Account: a}
		if p := m.activeProxyLocked(id); p != nil {
			cp := *p
			snap.Proxy = &cp
			snap.ExitIPs = parseExitIPs(p.ExitIPsJSON)
		}
		out = append(out, snap)
	}
	return out
}

func (m *Manager) GetAccountSnapshot(networkID string) (AccountSnapshot, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.accounts[networkID]
	if !ok {
		return AccountSnapshot{}, false
	}
	snap := AccountSnapshot{Account: *a}
	if p := m.activeProxyLocked(networkID); p != nil {
		cp := *p
		snap.Proxy = &cp
		snap.ExitIPs = parseExitIPs(p.ExitIPsJSON)
	}
	return snap, true
}

func (m *Manager) getAccountCopy(networkID string) *model.URNetworkAccount {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a := m.accounts[networkID]
	if a == nil {
		return nil
	}
	cp := *a
	return &cp
}

func (m *Manager) getActiveProxyCopy(networkID string) *model.URNetworkProxy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p := m.activeProxyLocked(networkID)
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

func (m *Manager) accountStillActive(networkID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a := m.accounts[networkID]
	return a != nil && a.Enabled && !m.stopped
}

// ---- Account CRUD ----

func (m *Manager) insertAccount(acct model.URNetworkAccount) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.accounts[acct.NetworkID]; exists {
		return fmt.Errorf("urnetwork account %s already exists", acct.NetworkID)
	}
	if err := m.engine.UpsertURNetworkAccount(acct); err != nil {
		return err
	}
	cp := acct
	m.accounts[acct.NetworkID] = &cp
	return nil
}

// updateAccount applies fn to a copy, persists it and swaps it into memory.
// retryAfter semantics: >0 set next retry delay, <0 clear retry, 0 leave as-is.
func (m *Manager) updateAccount(networkID string, retryAfter time.Duration, fn func(a *model.URNetworkAccount)) (*model.URNetworkAccount, error) {
	now := time.Now().UnixNano()
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.accounts[networkID]
	if !ok {
		return nil, ErrAccountNotFound
	}
	next := *a
	fn(&next)
	next.UpdatedAtNs = now
	if err := m.engine.UpsertURNetworkAccount(next); err != nil {
		return nil, err
	}
	*a = next
	switch {
	case retryAfter > 0:
		m.retryAfter[networkID] = now + int64(retryAfter)
	case retryAfter < 0:
		delete(m.retryAfter, networkID)
	}
	cp := next
	return &cp, nil
}

func (m *Manager) setAccountStatus(networkID, status, msg string, retryAfter time.Duration) {
	if _, err := m.updateAccount(networkID, retryAfter, func(a *model.URNetworkAccount) {
		a.Status = status
		a.LastError = msg
	}); err != nil && !errors.Is(err, ErrAccountNotFound) {
		m.logf("[URnetwork] 更新账号 %s 状态失败: %v", networkID, err)
	}
}

func (m *Manager) setAccountLastError(networkID, msg string) {
	if _, err := m.updateAccount(networkID, 0, func(a *model.URNetworkAccount) {
		a.LastError = msg
	}); err != nil && !errors.Is(err, ErrAccountNotFound) {
		m.logf("[URnetwork] 更新账号 %s 错误信息失败: %v", networkID, err)
	}
}

func (m *Manager) clearAccountError(networkID, status string) {
	if _, err := m.updateAccount(networkID, -1, func(a *model.URNetworkAccount) {
		a.Status = status
		a.LastError = ""
	}); err != nil && !errors.Is(err, ErrAccountNotFound) {
		m.logf("[URnetwork] 更新账号 %s 状态失败: %v", networkID, err)
	}
}

func (m *Manager) CreateAccounts(ctx context.Context, count int) (*CreateAccountsResult, error) {
	if count < 1 || count > 100 {
		return nil, fmt.Errorf("count 需在 1 到 100 之间")
	}
	m.createMu.Lock()
	defer m.createMu.Unlock()

	client := m.getClient()
	res := &CreateAccountsResult{Requested: count, Created: []model.URNetworkAccount{}}
	for i := 0; i < count; i++ {
		if err := ctx.Err(); err != nil {
			res.ErrorMessage = err.Error()
			break
		}
		created, err := client.CreateInstantAccount(ctx)
		if err != nil {
			res.ErrorMessage = humanizeSignupError(err)
			res.RetryAfterSeconds = RetryAfterSeconds(err)
			break
		}
		now := time.Now().UnixNano()
		acct := model.URNetworkAccount{
			NetworkID:     created.NetworkID,
			NetworkName:   created.NetworkName,
			Seedphrase:    created.Seedphrase,
			ByJWT:         created.ByJWT,
			Enabled:       true,
			CreatedAtNs:   now,
			UpdatedAtNs:   now,
			LastLoginAtNs: now,
			Status:        AccountStatusRotating,
		}
		if err := m.insertAccount(acct); err != nil {
			res.ErrorMessage = err.Error()
			break
		}
		m.logf("[URnetwork] 已创建即时账号 %s (%s)，恢复短语与 JWT 已保存", acct.NetworkName, acct.NetworkID)
		key, keyErr := client.CreateAPIKey(ctx, acct.ByJWT, "resin-"+acct.NetworkName)
		if keyErr == nil {
			if updated, err := m.updateAccount(acct.NetworkID, 0, func(a *model.URNetworkAccount) {
				a.APIKey = key
			}); err == nil && updated != nil {
				acct = *updated
			}
		} else {
			m.logf("[URnetwork] [%s] 创建长期 API Key 失败，稍后重试: %v", acct.NetworkName, keyErr)
			m.setAccountLastError(acct.NetworkID, "创建长期 API Key 失败，稍后重试: "+keyErr.Error())
			if cur := m.getAccountCopy(acct.NetworkID); cur != nil {
				acct = *cur
			}
		}
		m.triggerAccount(acct.NetworkID)
		if cur := m.getAccountCopy(acct.NetworkID); cur != nil {
			res.Created = append(res.Created, *cur)
		} else {
			res.Created = append(res.Created, acct)
		}
	}
	return res, nil
}

func humanizeSignupError(err error) string {
	msg := err.Error()
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "rate") || strings.Contains(lower, "too many") || strings.Contains(lower, "limit") {
		return "URnetwork 注册限流（同一来源 /29 每 24h 最多 5 个即时账号；/24 每小时 20、每天 50）。请稍后再试或在配置中设置 signup_proxy 更换注册出口。原始错误: " + msg
	}
	return msg
}

func (m *Manager) DeleteAccount(ctx context.Context, networkID string) error {
	acct := m.getAccountCopy(networkID)
	if acct == nil {
		return ErrAccountNotFound
	}
	// Disable in memory so a concurrent worker stops creating new proxies.
	m.mu.Lock()
	if a := m.accounts[networkID]; a != nil {
		a.Enabled = false
	}
	m.mu.Unlock()

	cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client := m.getClient()
	if err := m.removeAllRemoteProxiesWithCreds(cleanupCtx, client, acct); err != nil {
		m.logf("[URnetwork] [%s] 删除远端代理失败（继续删除本地账号）: %v", acct.NetworkName, err)
	}

	if err := m.engine.DeleteURNetworkAccount(networkID); err != nil && !errors.Is(err, state.ErrNotFound) {
		return err
	}
	if err := m.engine.DeleteURNetworkProxiesByNetwork(networkID); err != nil {
		return err
	}
	m.mu.Lock()
	delete(m.accounts, networkID)
	for cid, p := range m.proxies {
		if p.NetworkID == networkID {
			delete(m.proxies, cid)
		}
	}
	delete(m.activeByAccount, networkID)
	delete(m.pending, networkID)
	delete(m.forceRotate, networkID)
	delete(m.forceTest, networkID)
	delete(m.forceLogin, networkID)
	delete(m.retryAfter, networkID)
	delete(m.limiters, networkID)
	m.mu.Unlock()
	if err := m.syncSubscription(); err != nil {
		m.logf("[URnetwork] 更新托管订阅失败: %v", err)
	}
	m.logf("[URnetwork] 已删除账号 %s (%s)", acct.NetworkName, networkID)
	return nil
}

func (m *Manager) removeAllRemoteProxiesWithCreds(ctx context.Context, client *APIClient, acct *model.URNetworkAccount) error {
	token := acct.APIKey
	if token == "" {
		token = acct.ByJWT
	}
	if token == "" && acct.Seedphrase != "" {
		jwt, err := client.SeedphraseLogin(ctx, acct.Seedphrase)
		if err != nil {
			return err
		}
		token = jwt
	}
	if token == "" {
		return nil
	}
	listAndRemove := func(tok string) error {
		proxies, err := client.ListProxies(ctx, tok)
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
		return client.RemoveClients(ctx, tok, ids)
	}
	err := listAndRemove(token)
	if err != nil && IsUnauthorized(err) && acct.Seedphrase != "" {
		jwt, loginErr := client.SeedphraseLogin(ctx, acct.Seedphrase)
		if loginErr != nil {
			return err
		}
		return listAndRemove(jwt)
	}
	return err
}

func (m *Manager) FindLocations(ctx context.Context, query string) ([]ProviderLocation, error) {
	return m.getClient().FindProviderLocations(ctx, query)
}

// ---- Auth maintenance / quota ----

func (m *Manager) withAuth(ctx context.Context, client *APIClient, networkID string, fn func(token string) error) error {
	acct := m.getAccountCopy(networkID)
	if acct == nil {
		return ErrAccountNotFound
	}
	token := acct.APIKey
	if token == "" {
		token = acct.ByJWT
	}
	if token == "" {
		return errors.New("账号缺少可用凭据")
	}
	err := fn(token)
	if err == nil {
		return nil
	}
	if IsUnauthorized(err) && acct.Seedphrase != "" {
		if loginErr := m.relogin(ctx, client, networkID, true); loginErr != nil {
			return fmt.Errorf("%w（重新登录失败: %v）", err, loginErr)
		}
		acct = m.getAccountCopy(networkID)
		if acct == nil {
			return ErrAccountNotFound
		}
		token = acct.APIKey
		if token == "" {
			token = acct.ByJWT
		}
		if token == "" {
			return errors.New("重新登录后仍无可用凭据")
		}
		return fn(token)
	}
	return err
}

// maintainLogin refreshes the stored login JWT from the seedphrase without
// replacing an existing long-lived API key.
func (m *Manager) maintainLogin(ctx context.Context, client *APIClient, networkID string) error {
	return m.relogin(ctx, client, networkID, false)
}

// relogin exchanges the seedphrase for a fresh JWT. When recreateKey is true
// (or no API key exists), it also creates a new long-lived API key.
func (m *Manager) relogin(ctx context.Context, client *APIClient, networkID string, recreateKey bool) error {
	acct := m.getAccountCopy(networkID)
	if acct == nil {
		return ErrAccountNotFound
	}
	if acct.Seedphrase == "" {
		return errors.New("账号缺少恢复短语")
	}
	jwt, err := client.SeedphraseLogin(ctx, acct.Seedphrase)
	if err != nil {
		return err
	}
	now := time.Now().UnixNano()
	needKey := recreateKey || acct.APIKey == ""
	apiKey := acct.APIKey
	var keyErr error
	if needKey {
		apiKey, keyErr = client.CreateAPIKey(ctx, jwt, "resin-"+acct.NetworkName)
		if keyErr != nil {
			apiKey = ""
		}
	}
	_, updateErr := m.updateAccount(networkID, 0, func(a *model.URNetworkAccount) {
		a.ByJWT = jwt
		a.APIKey = apiKey
		a.LastLoginAtNs = now
	})
	if updateErr != nil {
		return updateErr
	}
	if needKey && keyErr != nil {
		return fmt.Errorf("创建长期 API Key 失败: %w", keyErr)
	}
	m.logf("[URnetwork] [%s] 登录已刷新（恢复短语换取新 JWT）", acct.NetworkName)
	return nil
}

func parseQuotaResetNs(bal *BalanceInfo, nowNs int64) int64 {
	if bal == nil {
		return 0
	}
	now := time.Unix(0, nowNs)
	var best time.Time
	for _, tr := range bal.ActiveTransferBalances {
		t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(tr.EndTime))
		if err != nil {
			t, err = time.Parse(time.RFC3339, strings.TrimSpace(tr.EndTime))
		}
		if err != nil {
			continue
		}
		if t.After(now) && (best.IsZero() || t.Before(best)) {
			best = t
		}
	}
	if best.IsZero() {
		if t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(bal.UpdateTime)); err == nil {
			best = t.Add(24 * time.Hour)
			for !best.After(now) {
				best = best.Add(24 * time.Hour)
			}
		}
	}
	if best.IsZero() {
		return 0
	}
	return best.UnixNano()
}

func (m *Manager) refreshQuota(ctx context.Context, client *APIClient, networkID string) error {
	var bal *BalanceInfo
	if err := m.withAuth(ctx, client, networkID, func(token string) error {
		var err error
		bal, err = client.GetBalance(ctx, token)
		return err
	}); err != nil {
		return err
	}
	now := time.Now().UnixNano()
	resetNs := parseQuotaResetNs(bal, now)
	cfg := m.Config()
	exhausted := bal.StartBalanceByteCount > 0 && bal.BalanceByteCount <= cfg.MinQuotaBytes
	acct := m.getAccountCopy(networkID)
	if acct == nil {
		return ErrAccountNotFound
	}
	_, err := m.updateAccount(networkID, 0, func(a *model.URNetworkAccount) {
		a.QuotaStartBytes = bal.StartBalanceByteCount
		a.QuotaBalanceBytes = bal.BalanceByteCount
		a.QuotaOpenTransferBytes = bal.OpenTransferByteCount
		a.QuotaResetAtNs = resetNs
		a.PlanLabel = bal.PlanLabel
		a.LastQuotaAtNs = now
		switch {
		case exhausted:
			a.Status = AccountStatusQuotaExhausted
			a.LastError = fmt.Sprintf("当日免费额度不足（剩余 %.2f MiB）", float64(bal.BalanceByteCount)/(1<<20))
		case a.Status == AccountStatusQuotaExhausted:
			a.Status = AccountStatusActive
			a.LastError = ""
		}
	})
	if err != nil {
		return err
	}
	m.logf("[URnetwork] [%s] 额度已刷新: %.2f / %.2f GiB（%s）", acct.NetworkName,
		float64(bal.BalanceByteCount)/(1<<30), float64(bal.StartBalanceByteCount)/(1<<30), bal.PlanLabel)
	return nil
}

// ---- Per-account reconciliation ----

func (m *Manager) processAccount(ctx context.Context, networkID string) {
	acct := m.getAccountCopy(networkID)
	if acct == nil || !acct.Enabled {
		return
	}
	cfg := m.Config()
	if !cfg.Enabled {
		return
	}
	client := m.getClient()
	checker := m.getChecker()
	forceRotate, forceTest, forceLogin := m.takeForces(networkID)

	// 1. Periodic login maintenance.
	needLogin := forceLogin || acct.LastLoginAtNs == 0 || acct.APIKey == "" ||
		time.Since(time.Unix(0, acct.LastLoginAtNs)) >= cfg.LoginRefreshInterval.Std()
	if needLogin {
		if err := m.maintainLogin(ctx, client, networkID); err != nil {
			if ctx.Err() != nil {
				return
			}
			m.setAccountLastError(networkID, "维持登录失败: "+err.Error())
			if acct.APIKey == "" {
				m.setAccountStatus(networkID, AccountStatusError, "维持登录失败: "+err.Error(), 30*time.Second)
				return
			}
			// Existing API key may still work; continue.
		}
	}

	// 2. Periodic quota refresh.
	wasQuotaExhausted := acct.Status == AccountStatusQuotaExhausted
	needQuota := forceLogin || acct.LastQuotaAtNs == 0 ||
		time.Since(time.Unix(0, acct.LastQuotaAtNs)) >= cfg.QuotaRefreshInterval.Std()
	if needQuota {
		if err := m.refreshQuota(ctx, client, networkID); err != nil && ctx.Err() == nil {
			m.setAccountLastError(networkID, "刷新额度失败: "+err.Error())
		}
		acct = m.getAccountCopy(networkID)
		if acct == nil {
			return
		}
	}
	if acct.Status == AccountStatusQuotaExhausted {
		if err := m.syncSubscription(); err != nil {
			m.logf("[URnetwork] 更新托管订阅失败: %v", err)
		}
		return
	}
	if wasQuotaExhausted && acct.Status != AccountStatusQuotaExhausted {
		// Re-validate the proxy before putting its node back into the pool.
		forceTest = true
	}

	// 3. Active proxy state.
	active := m.getActiveProxyCopy(networkID)
	if active != nil && active.Status == ProxyStatusActive && active.AcceptedAtNs > 0 && forceRotate {
		m.logf("[URnetwork] [%s] 手动刷新代理 %s（区域=%s provider=%s）", acct.NetworkName, shortClientID(active.ClientID), active.LocationName, providerLogLabel(active.PinnedProviderID))
		now := time.Now().UnixNano()
		_, _ = m.updateProxy(active.ClientID, func(p *model.URNetworkProxy) {
			p.Status = ProxyStatusReplaced
			p.ReplacedAtNs = now
		})
		_ = m.syncSubscription()
		active = nil
		forceTest = false
	}
	if active != nil && (active.Status != ProxyStatusActive || active.AcceptedAtNs == 0 || active.ReplacedAtNs != 0) {
		now := time.Now().UnixNano()
		_, _ = m.updateProxy(active.ClientID, func(p *model.URNetworkProxy) {
			p.Status = ProxyStatusRejected
			p.ReplacedAtNs = now
		})
		_ = m.syncSubscription()
		active = nil
	}
	if active == nil {
		if err := m.rotateUntilUsable(ctx, client, checker, networkID); err != nil && ctx.Err() == nil {
			m.logf("[URnetwork] [%s] 轮换代理失败: %v", acct.NetworkName, err)
		}
		return
	}

	// 4. Periodic availability/IDC test for the active proxy.
	sinceLastTest := time.Duration(0)
	if active.LastTestedAtNs > 0 {
		sinceLastTest = time.Since(time.Unix(0, active.LastTestedAtNs))
	}
	circuitOpen := m.resinNodeCircuitOpen(active)
	if circuitOpen {
		m.logf("[URnetwork] [%s] 节点处于熔断状态，触发 Resin 主动探活", acct.NetworkName)
		m.triggerResinNodeProbe(active)
	}
	// A freshly accepted proxy starts circuit-open until Resin's active probe
	// clears it; do not immediately re-run the expensive exit check and risk a
	// second random URnetwork exit. Circuit-triggered rechecks wait at least 30s.
	due := forceTest || active.LastTestedAtNs == 0 ||
		sinceLastTest >= cfg.TestInterval.Std() ||
		(circuitOpen && sinceLastTest >= 30*time.Second)
	if !m.proxyIncluded(acct, active) {
		due = true
	}
	if !due {
		return
	}
	res := checker.CheckProxyURL(ctx, active.HTTPSProxyURL)
	if ctx.Err() != nil {
		return
	}
	now := time.Now().UnixNano()
	if res.Acceptable() {
		m.applyProxySuccess(active.ClientID, res, now)
		m.clearAccountError(networkID, AccountStatusActive)
		if err := m.syncSubscription(); err != nil {
			m.logf("[URnetwork] 更新托管订阅失败: %v", err)
		}
		m.logf("[URnetwork] [%s] 代理通过周期检测（区域=%s provider=%s）: %s; %s", acct.NetworkName, active.LocationName, providerLogLabel(active.PinnedProviderID), summarizeExitIPs(res.Observations), summarizeIppure(res.Ippure))
		return
	}
	failMsg := res.Summary()
	failures := active.ConsecutiveFailures + 1
	if failures < cfg.FailureThreshold {
		m.applyProxyFailure(active.ClientID, failMsg, failures, now, res.Observations)
		m.setAccountLastError(networkID, fmt.Sprintf("代理检测失败(%d/%d): %s", failures, cfg.FailureThreshold, failMsg))
		m.logf("[URnetwork] [%s] 代理周期检测失败(%d/%d，区域=%s provider=%s): %s; %s", acct.NetworkName, failures, cfg.FailureThreshold, active.LocationName, providerLogLabel(active.PinnedProviderID), failMsg, summarizeIppure(res.Ippure))
		return
	}
	// Refresh quota before rotating; an exhausted account must not spin.
	if err := m.refreshQuota(ctx, client, networkID); err == nil {
		if cur := m.getAccountCopy(networkID); cur != nil && cur.Status == AccountStatusQuotaExhausted {
			m.applyProxyFailure(active.ClientID, failMsg, failures, now, res.Observations)
			_ = m.syncSubscription()
			return
		}
	}
	m.logf("[URnetwork] [%s] 代理检测失败，开始刷新（区域=%s provider=%s）: %s; %s", acct.NetworkName, active.LocationName, providerLogLabel(active.PinnedProviderID), failMsg, summarizeIppure(res.Ippure))
	m.applyProxyFailure(active.ClientID, failMsg, failures, now, res.Observations)
	_, _ = m.updateProxy(active.ClientID, func(p *model.URNetworkProxy) {
		p.Status = ProxyStatusReplaced
		p.ReplacedAtNs = time.Now().UnixNano()
	})
	_ = m.syncSubscription()
	if err := m.rotateUntilUsable(ctx, client, checker, networkID); err != nil && ctx.Err() == nil {
		m.logf("[URnetwork] [%s] 轮换代理失败: %v", acct.NetworkName, err)
	}
}

func providerLogLabel(providerID string) string {
	id := strings.TrimSpace(providerID)
	if id == "" {
		return "未钉住"
	}
	return shortClientID(id)
}

func summarizeIppure(v *IppureCheck) string {
	if v == nil {
		return "ippure=无结果"
	}
	parts := []string{}
	if v.IsResidential == nil {
		parts = append(parts, "isResidential=缺失")
	} else {
		parts = append(parts, fmt.Sprintf("isResidential=%t", *v.IsResidential))
	}
	if v.IP != "" {
		parts = append(parts, "ip="+v.IP)
	}
	if v.ASN != 0 {
		parts = append(parts, fmt.Sprintf("asn=%d", v.ASN))
	}
	if v.Organization != "" {
		parts = append(parts, "org="+v.Organization)
	}
	if v.FraudScore != nil {
		parts = append(parts, fmt.Sprintf("fraud_score=%d", *v.FraudScore))
	}
	return "ippure(" + strings.Join(parts, ", ") + ")"
}

func summarizeExitIPs(obs []ExitObservation) string {
	if len(obs) == 0 {
		return "无"
	}
	seen := map[string]bool{}
	var parts []string
	for _, o := range obs {
		if o.IP == "" || seen[o.IP] {
			continue
		}
		seen[o.IP] = true
		desc := o.IP
		meta := []string{}
		if o.Org != "" {
			meta = append(meta, o.Org)
		}
		if o.ASN != "" {
			meta = append(meta, o.ASN)
		}
		if len(meta) > 0 {
			desc += " (" + strings.Join(meta, ", ") + ")"
		}
		parts = append(parts, desc)
	}
	if len(parts) == 0 {
		return "无"
	}
	return strings.Join(parts, "; ")
}
