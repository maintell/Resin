package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/Resinat/Resin/internal/urnetwork"
	"log"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type Runner struct {
	api       *urnetwork.APIClient
	checker   *urnetwork.Checker
	state     *State
	statePath string
	outPath   string
	logger    *log.Logger

	providerSeen map[string]map[string]bool
	providerPool map[string][]urnetwork.ProviderCandidate
}

func NewRunner(api *urnetwork.APIClient, checker *urnetwork.Checker, st *State, statePath, outPath string, logger *log.Logger) *Runner {
	return &Runner{
		api:          api,
		checker:      checker,
		state:        st,
		statePath:    statePath,
		outPath:      outPath,
		logger:       logger,
		providerSeen: map[string]map[string]bool{},
		providerPool: map[string][]urnetwork.ProviderCandidate{},
	}
}

func (r *Runner) logf(format string, args ...any) {
	if r.logger != nil {
		r.logger.Printf(format, args...)
	}
}

func (r *Runner) save() error {
	return SaveState(r.statePath, r.state)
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

// resolveLocation turns --location-id / --location into a locationInfo.
// An empty query yields (nil, nil), meaning "Best available".
func resolveLocation(ctx context.Context, api *urnetwork.APIClient, query, locationID string) (*locationInfo, error) {
	if locationID != "" {
		return &locationInfo{LocationID: strings.TrimSpace(locationID), Name: strings.TrimSpace(locationID), LocationType: "manual"}, nil
	}
	q := strings.TrimSpace(query)
	if q == "" {
		return nil, nil
	}
	locations, err := api.FindProviderLocations(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("查询位置 %q 失败: %w", q, err)
	}
	loc := pickLocation(locations, q)
	if loc == nil {
		return nil, fmt.Errorf("未找到位置 %q（可用 `urproxy locations --query %q` 查看可选位置）", q, q)
	}
	return &locationInfo{
		LocationID:    loc.LocationID,
		Name:          loc.Name,
		LocationType:  loc.LocationType,
		CountryCode:   loc.CountryCode,
		ProviderCount: loc.ProviderCount,
	}, nil
}

func pickLocation(locations []urnetwork.ProviderLocation, query string) *urnetwork.ProviderLocation {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return nil
	}
	type scored struct {
		loc   urnetwork.ProviderLocation
		rank  int
		typ   int
		count int
	}
	typRank := func(t string) int {
		switch strings.ToLower(t) {
		case "country":
			return 0
		case "region":
			return 1
		case "city":
			return 2
		default:
			return 3
		}
	}
	var candidates []scored
	for _, loc := range locations {
		if loc.LocationID == "" {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(loc.Name))
		rank := 3
		switch {
		case name == q:
			rank = 0
		case len(q) == 2 && strings.EqualFold(loc.CountryCode, q) && strings.EqualFold(loc.LocationType, "country"):
			rank = 1
		case strings.HasPrefix(name, q):
			rank = 1
		case strings.Contains(name, q) || strings.Contains(q, name):
			rank = 2
		}
		if rank == 3 {
			continue
		}
		candidates = append(candidates, scored{loc: loc, rank: rank, typ: typRank(loc.LocationType), count: loc.ProviderCount})
	}
	if len(candidates) == 0 {
		return nil
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.rank != b.rank {
			return a.rank < b.rank
		}
		if a.typ != b.typ {
			return a.typ < b.typ
		}
		if a.count != b.count {
			return a.count > b.count
		}
		return a.loc.Name < b.loc.Name
	})
	best := candidates[0].loc
	return &best
}

func shortID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[:8] + "…"
}

// ---- Auth helpers ----

func (r *Runner) ensureAuth(ctx context.Context, acct *Account) error {
	if acct.APIKey == "" && acct.ByJWT != "" {
		key, err := r.api.CreateAPIKey(ctx, acct.ByJWT, "urproxy-"+acct.NetworkName)
		if err != nil {
			r.logf("[%s] 创建长期 API Key 失败，暂用 JWT: %v", acct.NetworkName, err)
		} else {
			acct.APIKey = key
			if err := r.save(); err != nil {
				return err
			}
		}
	}
	if acct.APIKey == "" && acct.ByJWT == "" {
		return errors.New("账号缺少可用凭据（API Key / JWT）")
	}
	return nil
}

func (r *Runner) relogin(ctx context.Context, acct *Account) error {
	if acct.Seedphrase == "" {
		return errors.New("账号缺少恢复短语，无法重新登录")
	}
	jwt, err := r.api.SeedphraseLogin(ctx, acct.Seedphrase)
	if err != nil {
		return err
	}
	acct.ByJWT = jwt
	if key, keyErr := r.api.CreateAPIKey(ctx, jwt, "urproxy-"+acct.NetworkName); keyErr == nil {
		acct.APIKey = key
	} else {
		acct.APIKey = ""
		r.logf("[%s] 重新创建 API Key 失败，使用 JWT: %v", acct.NetworkName, keyErr)
	}
	return r.save()
}

func (r *Runner) doAuthed(ctx context.Context, acct *Account, fn func(token string) error) error {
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
	var apiErr *urnetwork.APIError
	if errors.As(err, &apiErr) && (apiErr.StatusCode == 401 || apiErr.StatusCode == 403) && acct.Seedphrase != "" {
		r.logf("[%s] 凭据已失效（%v），用恢复短语重新登录…", acct.NetworkName, err)
		if loginErr := r.relogin(ctx, acct); loginErr != nil {
			return fmt.Errorf("%w（重新登录失败: %v）", err, loginErr)
		}
		token = acct.APIKey
		if token == "" {
			token = acct.ByJWT
		}
		return fn(token)
	}
	return err
}

// ---- Proxy slot management ----

func (r *Runner) clearActiveProxies(ctx context.Context, acct *Account) error {
	for attempt := 0; attempt < 6; attempt++ {
		var proxies []urnetwork.NetworkProxy
		if err := r.doAuthed(ctx, acct, func(token string) error {
			var err error
			proxies, err = r.api.ListProxies(ctx, token)
			return err
		}); err != nil {
			return fmt.Errorf("读取代理列表失败: %w", err)
		}
		if len(proxies) == 0 {
			return nil
		}
		ids := make([]string, 0, len(proxies))
		for _, p := range proxies {
			ids = append(ids, p.ClientID)
			desc := p.Description
			if desc == "" {
				desc = p.DeviceName
			}
			r.logf("[%s] 清理已有代理 %s (%s)", acct.NetworkName, desc, shortID(p.ClientID))
		}
		if err := r.doAuthed(ctx, acct, func(token string) error {
			return r.api.RemoveClients(ctx, token, ids)
		}); err != nil {
			return fmt.Errorf("删除已有代理失败: %w", err)
		}
		if err := sleepCtx(ctx, 300*time.Millisecond); err != nil {
			return err
		}
	}
	return errors.New("已有代理多次清理后仍存在")
}

func (r *Runner) deleteProxyByID(ctx context.Context, acct *Account, clientID string) error {
	return r.doAuthed(ctx, acct, func(token string) error {
		return r.api.RemoveClients(ctx, token, []string{clientID})
	})
}

// ---- Create rate limiter (free plan: 5 new proxies per minute per network) ----

type createLimiter struct {
	mu     sync.Mutex
	times  []time.Time
	limit  int
	window time.Duration
}

func newCreateLimiter(limit int) *createLimiter {
	if limit <= 0 {
		limit = 5
	}
	return &createLimiter{limit: limit, window: time.Minute}
}

func (l *createLimiter) WaitAndReserve(ctx context.Context, logf func(format string, args ...any)) error {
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
		if logf != nil {
			logf("已达到每分钟 %d 次创建代理上限，等待 %s…", l.limit, wait.Round(time.Second))
		}
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}
}

// ---- Provider pinning ----

func (r *Runner) nextPinnedProvider(ctx context.Context, acct *Account, locationID string) (*urnetwork.ProviderCandidate, error) {
	if locationID == "" {
		return nil, errors.New("--pin 需要指定区域（--location/--location-id），或在已有代理位置上刷新")
	}
	tried := make(map[string]bool, len(acct.TriedProviderIDs))
	for _, id := range acct.TriedProviderIDs {
		tried[id] = true
	}
	for {
		pool := r.providerPool[locationID]
		for len(pool) > 0 {
			cand := pool[0]
			pool = pool[1:]
			r.providerPool[locationID] = pool
			if tried[cand.ClientID] {
				continue
			}
			acct.TriedProviderIDs = append(acct.TriedProviderIDs, cand.ClientID)
			if err := r.save(); err != nil {
				return nil, err
			}
			return &cand, nil
		}
		seen := r.providerSeen[locationID]
		if seen == nil {
			seen = map[string]bool{}
			r.providerSeen[locationID] = seen
		}
		exclude := make([]string, 0, len(seen))
		for id := range seen {
			exclude = append(exclude, id)
		}
		var page []urnetwork.ProviderCandidate
		if err := r.doAuthed(ctx, acct, func(token string) error {
			var err error
			page, err = r.api.FindProviders2(ctx, token, locationID, exclude)
			return err
		}); err != nil {
			return nil, fmt.Errorf("枚举区域提供商失败: %w", err)
		}
		added := 0
		for _, c := range page {
			if c.ClientID == "" || seen[c.ClientID] {
				continue
			}
			seen[c.ClientID] = true
			r.providerPool[locationID] = append(r.providerPool[locationID], c)
			added++
		}
		sort.SliceStable(r.providerPool[locationID], func(i, j int) bool {
			a, b := r.providerPool[locationID][i], r.providerPool[locationID][j]
			if a.Tier != b.Tier {
				return a.Tier < b.Tier
			}
			if a.EstimatedBytesPerSec != b.EstimatedBytesPerSec {
				return a.EstimatedBytesPerSec > b.EstimatedBytesPerSec
			}
			return a.ClientID < b.ClientID
		})
		if added == 0 && len(r.providerPool[locationID]) == 0 {
			return nil, errors.New("该区域没有更多可用提供商；可尝试不带 --pin 刷新，或稍后再试")
		}
	}
}

func providerLabel(p *urnetwork.ProviderCandidate) string {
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

// ---- Provisioning ----

func summarizeObservations(obs []urnetwork.ExitObservation) string {
	if len(obs) == 0 {
		return "无"
	}
	seenIP := map[string]bool{}
	var parts []string
	for _, o := range obs {
		if seenIP[o.IP] {
			continue
		}
		seenIP[o.IP] = true
		desc := o.IP
		meta := []string{}
		if o.Org != "" {
			meta = append(meta, o.Org)
		}
		if o.ASN != "" {
			meta = append(meta, o.ASN)
		}
		if o.Hosting != nil {
			meta = append(meta, fmt.Sprintf("hosting=%t", *o.Hosting))
		}
		if o.ScamalyticsDatacenter != nil {
			meta = append(meta, "scamalytics_dc="+strings.Join(o.ScamalyticsDatacenter, "/"))
		}
		if len(meta) > 0 {
			desc += " (" + strings.Join(meta, ", ") + ")"
		}
		parts = append(parts, desc)
	}
	return strings.Join(parts, "; ")
}

func summarizeFailure(res urnetwork.CheckResult) string {
	if len(res.Reasons) > 0 {
		return truncate(strings.Join(res.Reasons, " | "), 500)
	}
	if len(res.ProbeErrors) > 0 {
		return "探测失败: " + truncate(strings.Join(res.ProbeErrors, " | "), 400)
	}
	return "出口检测未通过"
}

func (r *Runner) provisionAccount(
	ctx context.Context,
	acct *Account,
	loc *locationInfo,
	pin bool,
	maxAttempts int,
	maxCreatesPerMinute int,
) error {
	if maxAttempts <= 0 {
		maxAttempts = 30
	}
	if pin && (loc == nil || loc.LocationID == "") {
		return errors.New("--pin 需要指定区域（--location/--location-id），或账号已有带位置的成功代理")
	}
	if err := r.ensureAuth(ctx, acct); err != nil {
		return err
	}
	limiter := newCreateLimiter(maxCreatesPerMinute)
	attempted := 0
	rateWaits, activeWaits, transientWaits := 0, 0, 0

	for attempted < maxAttempts {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := r.clearActiveProxies(ctx, acct); err != nil {
			return err
		}

		var pinProvider *urnetwork.ProviderCandidate
		if pin {
			p, err := r.nextPinnedProvider(ctx, acct, loc.LocationID)
			if err != nil {
				return err
			}
			pinProvider = p
		}

		logf := func(format string, args ...any) {
			r.logf("[%s] "+format, append([]any{acct.NetworkName}, args...)...)
		}
		if err := limiter.WaitAndReserve(ctx, logf); err != nil {
			return err
		}

		spec := urnetwork.ProxyLocationSpec{}
		pinNote := ""
		switch {
		case pin:
			spec.ProviderClientID = pinProvider.ClientID
			pinNote = "（钉住 " + providerLabel(pinProvider) + "）"
		case loc != nil && loc.LocationID != "":
			spec.LocationID = loc.LocationID
		default:
			spec.BestAvailable = true
		}

		description := fmt.Sprintf("urproxy-%s-a%d", acct.NetworkName, attempted+1)
		var created *urnetwork.CreateProxyResult
		err := r.doAuthed(ctx, acct, func(token string) error {
			res, e := r.api.CreateProxy(ctx, token, description, spec)
			if e != nil {
				return e
			}
			created = res
			return nil
		})
		if err != nil {
			var pcErr *urnetwork.ProxyCreateError
			if errors.As(err, &pcErr) {
				switch {
				case pcErr.IsRateLimit():
					rateWaits++
					if rateWaits > 6 {
						return fmt.Errorf("连续触发创建频率限制: %s", pcErr.Message)
					}
					r.logf("[%s] 触发创建频率限制，等待 61 秒后重试（%s）", acct.NetworkName, pcErr.Message)
					if err := sleepCtx(ctx, 61*time.Second); err != nil {
						return err
					}
					continue
				case pcErr.IsActiveProxyLimit():
					activeWaits++
					if activeWaits > 6 {
						return fmt.Errorf("无法释放活跃代理名额: %s", pcErr.Message)
					}
					r.logf("[%s] 活跃代理名额仍被占用，清理后重试（%s）", acct.NetworkName, pcErr.Message)
					if err := sleepCtx(ctx, time.Second); err != nil {
						return err
					}
					continue
				default:
					return fmt.Errorf("创建代理失败: %w", pcErr)
				}
			}
			var apiErr *urnetwork.APIError
			if errors.As(err, &apiErr) && apiErr.RetryAfterSeconds > 0 {
				transientWaits++
				if transientWaits > 3 {
					return fmt.Errorf("创建代理失败: %w", err)
				}
				r.logf("[%s] 创建代理限流，等待 %d 秒: %v", acct.NetworkName, apiErr.RetryAfterSeconds, err)
				if err := sleepCtx(ctx, time.Duration(apiErr.RetryAfterSeconds)*time.Second); err != nil {
					return err
				}
				continue
			}
			transientWaits++
			if transientWaits <= 2 {
				r.logf("[%s] 创建代理请求失败，2 秒后重试: %v", acct.NetworkName, err)
				if err := sleepCtx(ctx, 2*time.Second); err != nil {
					return err
				}
				continue
			}
			return fmt.Errorf("创建代理失败: %w", err)
		}
		rateWaits, activeWaits, transientWaits = 0, 0, 0

		prov := &ProvisionedProxy{
			ClientID:       created.ClientID,
			HTTPSProxyURL:  created.HTTPSProxyURL,
			HTTPProxyURL:   created.HTTPProxyURL,
			ProxyHost:      created.ProxyHost,
			HTTPSProxyPort: created.HTTPSProxyPort,
			AuthToken:      created.AuthToken,
			Description:    description,
		}
		if loc != nil {
			copyLoc := *loc
			prov.Location = &copyLoc
		} else {
			prov.Location = &locationInfo{Name: "Best available"}
		}
		if pinProvider != nil {
			prov.PinnedProviderID = pinProvider.ClientID
		}
		acct.Proxy = prov
		if err := r.save(); err != nil {
			return err
		}

		proxyURL, parseErr := url.Parse(created.HTTPSProxyURL)
		if parseErr != nil {
			_ = r.deleteProxyByID(ctx, acct, created.ClientID)
			acct.Proxy = nil
			_ = r.save()
			return fmt.Errorf("代理 URL 无效: %w", parseErr)
		}

		r.logf("[%s] 第 %d 次尝试：已创建 HTTPS 代理%s，检测出口 IP…", acct.NetworkName, attempted+1, pinNote)
		checkRes := r.checker.CheckProxy(ctx, proxyURL)
		attempted++
		acct.Attempts++

		if checkRes.Acceptable() {
			prov.ExitIPs = checkRes.Observations
			prov.AcceptedAt = time.Now().UTC()
			acct.LastError = ""
			if err := r.save(); err != nil {
				return err
			}
			if err := WriteProxyList(r.outPath, r.state); err != nil {
				return err
			}
			r.logf("[%s] 成功：第 %d 次尝试获得非 IDC 出口：%s", acct.NetworkName, attempted, summarizeObservations(checkRes.Observations))
			return nil
		}

		summary := summarizeFailure(checkRes)
		r.logf("[%s] 第 %d 次尝试未通过：%s", acct.NetworkName, attempted, summary)
		acct.LastError = summary
		if err := r.deleteProxyByID(ctx, acct, created.ClientID); err != nil {
			r.logf("[%s] 删除未通过代理失败（下次尝试前会再次清理）: %v", acct.NetworkName, err)
		}
		acct.Proxy = nil
		if err := r.save(); err != nil {
			return err
		}
	}
	return fmt.Errorf("在 %d 次尝试内未找到非 IDC 出口（最后结果: %s）", maxAttempts, acct.LastError)
}

// createAccounts creates count new Instant Accounts and saves each one as soon
// as its credential exists.
func (r *Runner) createAccounts(ctx context.Context, count int) ([]*Account, error) {
	var created []*Account
	for i := 0; i < count; i++ {
		if err := ctx.Err(); err != nil {
			return created, err
		}
		r.logf("创建第 %d/%d 个即时账号（POST /auth/network-create）…", i+1, count)
		createdAcct, err := r.api.CreateInstantAccount(ctx)
		if err != nil {
			return created, fmt.Errorf("创建第 %d 个账号失败: %w", i+1, err)
		}
		acct := &Account{
			NetworkID:   createdAcct.NetworkID,
			NetworkName: createdAcct.NetworkName,
			Seedphrase:  createdAcct.Seedphrase,
			ByJWT:       createdAcct.ByJWT,
			CreatedAt:   createdAcct.CreatedAt,
		}
		key, keyErr := r.api.CreateAPIKey(ctx, acct.ByJWT, "urproxy-"+acct.NetworkName)
		if keyErr != nil {
			r.logf("[%s] 创建长期 API Key 失败，先使用 JWT: %v", acct.NetworkName, keyErr)
		} else {
			acct.APIKey = key
		}
		r.state.Accounts = append(r.state.Accounts, acct)
		if err := r.save(); err != nil {
			return created, fmt.Errorf("保存新账号状态失败: %w", err)
		}
		r.logf("[%s] 账号已创建（network_id=%s，恢复短语和 API Key 已保存到 %s）",
			acct.NetworkName, acct.NetworkID, r.statePath)
		created = append(created, acct)
	}
	return created, nil
}

func newLogger() *log.Logger {
	return log.New(os.Stdout, "", log.Ltime)
}
