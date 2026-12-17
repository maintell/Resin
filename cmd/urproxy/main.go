package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/Resinat/Resin/internal/urnetwork"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

const usageText = `urproxy — URnetwork (ur.io) 免费 HTTPS 代理自动开户与“抽卡”工具

用法:
  urproxy run [flags]        创建即时账号，并自动刷新 HTTPS 代理直到出口不是 IDC IP
  urproxy refresh [flags]    对已保存账号重新刷新 HTTPS 代理
  urproxy check [flags]      检测一个 HTTPS 代理的出口 IP 是否属于 IDC
  urproxy locations [flags]  查询可选区域（国家/地区/城市）及 location_id

示例:
  urproxy locations --query Japan
  urproxy run --accounts 1 --location "United States"
  urproxy run --accounts 1 --location Japan --pin --max-attempts 20
  urproxy refresh --account buddy-scan-93 --pin
  urproxy check --proxy "https://<token>.<host>:<port>"

说明:
  - 账号使用官方无邮箱“即时账号”（POST /auth/network-create，返回恢复短语 + JWT），
    随后立即创建长期 API Key；恢复短语、JWT、API Key、代理 URL 都保存在状态文件中。
  - 免费版限制：每天 30 GiB、同时 1 条活跃托管代理、每分钟最多新建 5 条代理；
    免费版不支持 rotate-exit（属 UR Pro），因此“刷新”= 删除旧代理 + 新建代理。
  - 即时账号按注册来源 IP 限流：每个 /29 每 24h 最多 5 个，/24 每小时 20 个、每天 50 个。
    需要更多账号时可用 --signup-proxy 指定不同的注册出口。
  - IDC 判定综合：通过代理探测多个 HTTPS 端点，再结合 ip-api（hosting 字段）、
    Scamalytics（Datacenter）以及常见机房组织/ASN 名单；无法判定的出口也会被淘汰。
`

type probeFlags struct {
	probes        string
	probeTimeout  time.Duration
	noScamalytics bool
	idcKeywords   string
	idcASNs       string
}

func (p *probeFlags) bind(fs *flag.FlagSet) {
	fs.StringVar(&p.probes, "probes", "myip,ipinfo,ipwhois", "通过代理探测的端点，逗号分隔（myip,ipinfo,ipwhois）")
	fs.DurationVar(&p.probeTimeout, "probe-timeout", 20*time.Second, "单次出口探测超时")
	fs.BoolVar(&p.noScamalytics, "no-scamalytics", false, "禁用 Scamalytics 页面查询（更快，但只用 ip-api 与组织/ASN 名单）")
	fs.StringVar(&p.idcKeywords, "idc-keywords", "", "额外的机房组织关键词，逗号分隔")
	fs.StringVar(&p.idcASNs, "idc-asns", "", "额外的机房 ASN 号（仅数字），逗号分隔")
}

func (p *probeFlags) policy() (urnetwork.IDCPolicy, error) {
	policy := urnetwork.IDCPolicy{}
	for _, kw := range strings.Split(p.idcKeywords, ",") {
		if kw = strings.TrimSpace(kw); kw != "" {
			policy.ExtraKeywords = append(policy.ExtraKeywords, kw)
		}
	}
	for _, raw := range strings.Split(p.idcASNs, ",") {
		raw = strings.ToUpper(strings.TrimSpace(raw))
		raw = strings.TrimPrefix(raw, "AS")
		if raw == "" {
			continue
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			return policy, fmt.Errorf("无效的 ASN %q", raw)
		}
		policy.ExtraASNs = append(policy.ExtraASNs, n)
	}
	return policy, nil
}

func (p *probeFlags) newChecker() (*urnetwork.Checker, error) {
	policy, err := p.policy()
	if err != nil {
		return nil, err
	}
	return urnetwork.NewChecker(p.probes, p.probeTimeout, policy, !p.noScamalytics)
}

func cmdRun(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	accounts := fs.Int("accounts", 1, "要创建的即时账号数量")
	location := fs.String("location", "", "区域搜索词（国家/地区/城市）；留空使用 Best available")
	locationID := fs.String("location-id", "", "直接指定 location_id（优先于 --location）")
	pin := fs.Bool("pin", false, "每次尝试钉住区域内的一个提供商（单一稳定出口）；默认由平台自动分配")
	maxAttempts := fs.Int("max-attempts", 30, "每个账号最多创建+探测代理次数")
	statePath := fs.String("state", "urproxy-state.json", "账号与代理状态文件")
	outPath := fs.String("out", "urproxy-proxies.txt", "成功代理 URI 列表输出文件")
	signupProxy := fs.String("signup-proxy", "", "仅用于注册账号的出站代理 URL（可选，用于更换注册源 IP）")
	maxCPM := fs.Int("max-creates-per-minute", 5, "每账号每分钟最多创建代理次数（免费版上限为 5）")
	var pf probeFlags
	pf.bind(fs)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "用法: urproxy run [flags]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *accounts < 1 {
		return errors.New("--accounts 至少为 1")
	}
	if *maxAttempts < 1 {
		return errors.New("--max-attempts 至少为 1")
	}

	api, err := urnetwork.NewAPIClient(*signupProxy)
	if err != nil {
		return err
	}
	checker, err := pf.newChecker()
	if err != nil {
		return err
	}
	st, err := LoadState(*statePath)
	if err != nil {
		return err
	}
	loc, err := resolveLocation(ctx, api, *location, *locationID)
	if err != nil {
		return err
	}
	logger := newLogger()
	if loc != nil {
		logger.Printf("目标区域: %s (%s, country=%s, providers=%d, location_id=%s)",
			loc.Name, loc.LocationType, strings.ToUpper(loc.CountryCode), loc.ProviderCount, loc.LocationID)
	} else {
		logger.Printf("目标区域: Best available（未指定 --location）")
	}
	runner := NewRunner(api, checker, st, *statePath, *outPath, logger)

	created, signupErr := runner.createAccounts(ctx, *accounts)
	if signupErr != nil {
		logger.Printf("注册中断: %v", signupErr)
		logger.Printf("提示: 即时账号按来源 IP 限流（/29 每 24h 5 个；/24 每小时 20 个、每天 50 个）；可用 --signup-proxy 更换注册出口")
		if len(created) == 0 {
			return signupErr
		}
	}

	okCount := 0
	var failures []string
	for _, acct := range created {
		if err := runner.provisionAccount(ctx, acct, loc, *pin, *maxAttempts, *maxCPM); err != nil {
			acct.LastError = err.Error()
			_ = runner.save()
			failures = append(failures, fmt.Sprintf("%s: %v", acct.NetworkName, err))
			logger.Printf("[%s] 失败: %v", acct.NetworkName, err)
			continue
		}
		okCount++
	}

	fmt.Printf("\n=== 完成 ===\n创建账号 %d/%d，成功获得非 IDC 代理 %d 个\n", len(created), *accounts, okCount)
	for _, acct := range created {
		if acct.Proxy != nil && !acct.Proxy.AcceptedAt.IsZero() {
			fmt.Printf("  [成功] %s -> %s\n", acct.NetworkName, summarizeObservations(acct.Proxy.ExitIPs))
		} else {
			fmt.Printf("  [失败] %s -> %s\n", acct.NetworkName, truncate(acct.LastError, 220))
		}
	}
	if okCount > 0 {
		fmt.Printf("代理列表: %s\n状态文件: %s（含凭据，请勿泄露）\n", *outPath, *statePath)
	}
	if signupErr != nil {
		failures = append(failures, signupErr.Error())
	}
	if len(failures) > 0 {
		return fmt.Errorf("%d 项失败；首个原因: %s", len(failures), failures[0])
	}
	return nil
}

func cmdRefresh(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("refresh", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	accountFilter := fs.String("account", "", "要刷新的账号（network_name 或 network_id，逗号分隔；留空表示全部）")
	location := fs.String("location", "", "覆盖区域搜索词（国家/地区/城市）；留空沿用账号上次成功代理的位置")
	locationID := fs.String("location-id", "", "覆盖 location_id（优先于 --location）")
	pin := fs.Bool("pin", false, "每次尝试钉住区域内的一个提供商（单一稳定出口）")
	maxAttempts := fs.Int("max-attempts", 30, "每个账号最多创建+探测代理次数")
	statePath := fs.String("state", "urproxy-state.json", "账号与代理状态文件")
	outPath := fs.String("out", "urproxy-proxies.txt", "成功代理 URI 列表输出文件")
	maxCPM := fs.Int("max-creates-per-minute", 5, "每账号每分钟最多创建代理次数（免费版上限为 5）")
	var pf probeFlags
	pf.bind(fs)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "用法: urproxy refresh [flags]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *maxAttempts < 1 {
		return errors.New("--max-attempts 至少为 1")
	}

	api, err := urnetwork.NewAPIClient("")
	if err != nil {
		return err
	}
	checker, err := pf.newChecker()
	if err != nil {
		return err
	}
	st, err := LoadState(*statePath)
	if err != nil {
		return err
	}
	if len(st.Accounts) == 0 {
		return fmt.Errorf("状态文件中没有账号: %s", *statePath)
	}

	var targets []*Account
	if strings.TrimSpace(*accountFilter) == "" {
		for _, acct := range st.Accounts {
			if acct != nil {
				targets = append(targets, acct)
			}
		}
	} else {
		seen := map[string]bool{}
		for _, raw := range strings.Split(*accountFilter, ",") {
			q := strings.TrimSpace(raw)
			if q == "" {
				continue
			}
			acct := st.FindAccount(q)
			if acct == nil {
				return fmt.Errorf("找不到账号 %q", q)
			}
			if !seen[acct.NetworkID] {
				seen[acct.NetworkID] = true
				targets = append(targets, acct)
			}
		}
	}
	if len(targets) == 0 {
		return errors.New("--account 未匹配到任何账号")
	}

	overrideLoc, err := resolveLocation(ctx, api, *location, *locationID)
	if err != nil {
		return err
	}
	logger := newLogger()
	runner := NewRunner(api, checker, st, *statePath, *outPath, logger)

	okCount := 0
	var failures []string
	for _, acct := range targets {
		loc := overrideLoc
		if loc == nil && acct.Proxy != nil && acct.Proxy.Location != nil && acct.Proxy.Location.LocationID != "" {
			loc = acct.Proxy.Location
		}
		if loc != nil {
			logger.Printf("[%s] 目标区域: %s (%s, location_id=%s)", acct.NetworkName, loc.Name, loc.LocationType, loc.LocationID)
		} else {
			logger.Printf("[%s] 目标区域: Best available", acct.NetworkName)
		}
		if err := runner.provisionAccount(ctx, acct, loc, *pin, *maxAttempts, *maxCPM); err != nil {
			acct.LastError = err.Error()
			_ = runner.save()
			failures = append(failures, fmt.Sprintf("%s: %v", acct.NetworkName, err))
			logger.Printf("[%s] 失败: %v", acct.NetworkName, err)
			continue
		}
		okCount++
	}

	fmt.Printf("\n=== 完成 ===\n刷新账号 %d 个，成功 %d 个\n", len(targets), okCount)
	for _, acct := range targets {
		if acct.Proxy != nil && !acct.Proxy.AcceptedAt.IsZero() {
			fmt.Printf("  [成功] %s -> %s\n", acct.NetworkName, summarizeObservations(acct.Proxy.ExitIPs))
		} else {
			fmt.Printf("  [失败] %s -> %s\n", acct.NetworkName, truncate(acct.LastError, 220))
		}
	}
	if okCount > 0 {
		fmt.Printf("代理列表: %s\n状态文件: %s（含凭据，请勿泄露）\n", *outPath, *statePath)
	}
	if len(failures) > 0 {
		return fmt.Errorf("%d 个账号失败；首个原因: %s", len(failures), failures[0])
	}
	return nil
}

func cmdCheck(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	proxyStr := fs.String("proxy", "", "要检测的 HTTPS 代理 URL（也可作为位置参数传入）")
	var pf probeFlags
	pf.bind(fs)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "用法: urproxy check --proxy https://<token>.<host>:<port> [flags]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	target := strings.TrimSpace(*proxyStr)
	if target == "" && fs.NArg() > 0 {
		target = strings.TrimSpace(fs.Arg(0))
	}
	if target == "" {
		return errors.New("需要 --proxy 或代理 URL 位置参数")
	}
	proxyURL, err := url.Parse(target)
	if err != nil || proxyURL.Scheme == "" || proxyURL.Host == "" {
		return fmt.Errorf("代理 URL 格式无效: %q", target)
	}
	if proxyURL.Scheme != "https" && proxyURL.Scheme != "http" {
		return fmt.Errorf("代理 URL 需为 https://（URnetwork 托管 HTTPS 代理）: %q", proxyURL.Scheme)
	}
	checker, err := pf.newChecker()
	if err != nil {
		return err
	}
	res := checker.CheckProxy(ctx, proxyURL)

	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "探测\t出口 IP\t组织/ASN\t关键字段\t判定")
	for _, obs := range res.Observations {
		verdict := "非IDC"
		if obs.IDC {
			verdict = "IDC"
		} else if !obs.Verified {
			verdict = "无法判定"
		}
		meta := obs.Org
		if obs.ASN != "" {
			if meta != "" {
				meta += " / "
			}
			meta += obs.ASN
		}
		var flags []string
		if obs.Hosting != nil {
			flags = append(flags, fmt.Sprintf("hosting=%t", *obs.Hosting))
		}
		if obs.IPAPIProxy != nil {
			flags = append(flags, fmt.Sprintf("ipapi_proxy=%t", *obs.IPAPIProxy))
		}
		if len(obs.ScamalyticsDatacenter) > 0 {
			flags = append(flags, "scamalytics_dc="+strings.Join(obs.ScamalyticsDatacenter, "/"))
		}
		if len(obs.LookupErrors) > 0 {
			flags = append(flags, "lookup_errors="+truncate(strings.Join(obs.LookupErrors, "; "), 120))
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", obs.Probe, obs.IP, meta, strings.Join(flags, ", "), verdict)
	}
	_ = w.Flush()
	for _, pe := range res.ProbeErrors {
		fmt.Printf("探测失败: %s\n", pe)
	}
	if res.IDC {
		fmt.Printf("\n结论: 检测到 IDC 出口，不通过\n")
		for _, reason := range res.Reasons {
			fmt.Printf("  - %s\n", reason)
		}
		return errors.New("代理出口被判定为 IDC")
	}
	if !res.Verified || len(res.Observations) == 0 {
		fmt.Printf("\n结论: 无法判定/探测不完整，不通过\n")
		for _, reason := range res.Reasons {
			fmt.Printf("  - %s\n", reason)
		}
		return errors.New("代理出口未能确认是非 IDC")
	}
	fmt.Printf("\n结论: 非 IDC 出口，通过\n")
	return nil
}

func cmdLocations(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("locations", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	query := fs.String("query", "", "搜索词（国家/地区/城市）；留空列出主要国家")
	limit := fs.Int("limit", 50, "最多显示条数")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "用法: urproxy locations [--query 关键词] [--limit N]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Allow `urproxy locations Japan` as shorthand for --query Japan.
	queryParts := append([]string{*query}, fs.Args()...)
	q := strings.TrimSpace(strings.Join(queryParts, " "))
	api, err := urnetwork.NewAPIClient("")
	if err != nil {
		return err
	}
	locs, err := api.FindProviderLocations(ctx, q)
	if err != nil {
		return fmt.Errorf("查询位置失败: %w", err)
	}
	if len(locs) == 0 {
		fmt.Printf("未找到位置 %q\n", q)
		return nil
	}
	sort.SliceStable(locs, func(i, j int) bool {
		if locs[i].ProviderCount != locs[j].ProviderCount {
			return locs[i].ProviderCount > locs[j].ProviderCount
		}
		return locs[i].Name < locs[j].Name
	})
	if *limit > 0 && len(locs) > *limit {
		locs = locs[:*limit]
	}
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "名称\t类型\t国家\t提供商数\tlocation_id")
	for _, loc := range locs {
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\n", loc.Name, loc.LocationType, strings.ToUpper(loc.CountryCode), loc.ProviderCount, loc.LocationID)
	}
	_ = w.Flush()
	return nil
}

func printUsage() {
	fmt.Print(usageText)
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	if cmd == "-h" || cmd == "--help" || cmd == "help" {
		printUsage()
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	var err error
	switch cmd {
	case "run":
		err = cmdRun(ctx, os.Args[2:])
	case "refresh":
		err = cmdRefresh(ctx, os.Args[2:])
	case "check":
		err = cmdCheck(ctx, os.Args[2:])
	case "locations":
		err = cmdLocations(ctx, os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "未知子命令 %q\n\n", cmd)
		printUsage()
		os.Exit(2)
	}
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "\n错误: %v\n", err)
		os.Exit(1)
	}
}
