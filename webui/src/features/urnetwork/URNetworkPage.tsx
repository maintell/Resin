import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Copy, Plus, RefreshCw, Trash2, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card } from "../../components/ui/Card";
import { Input } from "../../components/ui/Input";
import { Switch } from "../../components/ui/Switch";
import { ToastContainer } from "../../components/ui/Toast";
import { useToast } from "../../hooks/useToast";
import { useI18n } from "../../i18n";
import { formatApiErrorMessage } from "../../lib/error-message";
import { formatDateTime, formatRelativeTime } from "../../lib/time";
import {
  createURNetworkAccounts,
  deleteURNetworkAccount,
  findURNetworkLocations,
  getURNetworkConfig,
  getURNetworkCredentials,
  listURNetworkAccounts,
  triggerURNetworkAction,
  updateURNetworkConfig,
} from "./api";
import type {
  URAccount,
  URAction,
  URExitObservation,
  URNetworkConfig,
  URProxy,
  URLocation,
} from "./types";
import "./urnetwork.css";

type TranslateFn = (text: string, options?: Record<string, unknown>) => string;
type BadgeVariant = "neutral" | "success" | "warning" | "danger" | "info" | "accent" | "muted";

const GIB = 1024 ** 3;
const MIB = 1024 ** 2;

type ConfigForm = {
  enabled: boolean;
  pin_provider: boolean;
  location_id: string;
  location_name: string;
  location_type: string;
  country_code: string;
  test_interval: string;
  quota_refresh_interval: string;
  login_refresh_interval: string;
  failure_threshold: string;
  min_quota_mib: string;
  max_attempts_per_rotation: string;
  probe_timeout: string;
  probes: string;
  use_scamalytics: boolean;
  idc_keywords: string;
  idc_asns: string;
  signup_proxy: string;
};

function formatGiB(bytes: number): string {
  if (!Number.isFinite(bytes)) {
    return "-";
  }
  return (bytes / GIB).toFixed(2);
}

function shortId(id: string): string {
  const v = (id || "").trim();
  if (v.length <= 8) {
    return v;
  }
  return `${v.slice(0, 8)}…`;
}

function configToForm(cfg: URNetworkConfig): ConfigForm {
  return {
    enabled: cfg.enabled,
    pin_provider: cfg.pin_provider,
    location_id: cfg.location_id || "",
    location_name: cfg.location_name || "",
    location_type: cfg.location_type || "",
    country_code: cfg.country_code || "",
    test_interval: cfg.test_interval || "",
    quota_refresh_interval: cfg.quota_refresh_interval || "",
    login_refresh_interval: cfg.login_refresh_interval || "",
    failure_threshold: String(cfg.failure_threshold ?? 1),
    min_quota_mib: String(Math.round(((cfg.min_quota_bytes ?? 0) / MIB) * 100) / 100),
    max_attempts_per_rotation: String(cfg.max_attempts_per_rotation ?? 0),
    probe_timeout: cfg.probe_timeout || "",
    probes: cfg.probes || "",
    use_scamalytics: cfg.use_scamalytics,
    idc_keywords: (cfg.idc_keywords || []).join(", "),
    idc_asns: (cfg.idc_asns || []).join(", "),
    signup_proxy: cfg.signup_proxy || "",
  };
}

function accountStatusMeta(status: string, t: TranslateFn): { label: string; variant: BadgeVariant } {
  switch (status) {
    case "active":
      return { label: t("正常"), variant: "success" };
    case "rotating":
      return { label: t("轮换中"), variant: "info" };
    case "quota_exhausted":
      return { label: t("额度耗尽"), variant: "warning" };
    case "error":
      return { label: t("异常"), variant: "danger" };
    default:
      return { label: status || "-", variant: "neutral" };
  }
}

function proxyStatusMeta(status: string, t: TranslateFn): { label: string; variant: BadgeVariant } {
  switch (status) {
    case "active":
      return { label: t("可用"), variant: "success" };
    case "testing":
      return { label: t("检测中"), variant: "info" };
    case "rejected":
      return { label: t("未通过"), variant: "danger" };
    case "replaced":
      return { label: t("已替换"), variant: "muted" };
    default:
      return { label: status || "-", variant: "neutral" };
  }
}

function nodeStatusMeta(proxy: URProxy, t: TranslateFn): { label: string; variant: BadgeVariant } | null {
  if (proxy.status !== "active") {
    return null;
  }
  if (!proxy.node_in_pool) {
    return { label: t("等待入池"), variant: "muted" };
  }
  if (proxy.node_circuit_open) {
    return { label: t("节点熔断"), variant: "danger" };
  }
  if (proxy.node_healthy) {
    return { label: t("节点健康"), variant: "success" };
  }
  return { label: t("节点异常"), variant: "warning" };
}

function uniqueExitIPs(proxy: URProxy | undefined): URExitObservation[] {
  if (!proxy || !proxy.exit_ips) {
    return [];
  }
  const seen = new Set<string>();
  const out: URExitObservation[] = [];
  for (const obs of proxy.exit_ips) {
    if (!obs.ip || seen.has(obs.ip)) {
      continue;
    }
    seen.add(obs.ip);
    out.push(obs);
  }
  return out;
}

function actionLabel(action: URAction, t: TranslateFn): string {
  switch (action) {
    case "rotate":
      return t("轮换");
    case "test":
      return t("测试");
    case "refresh_login":
      return t("刷新登录");
    default:
      return action;
  }
}

type AccountRowProps = {
  account: URAccount;
  t: TranslateFn;
  busy: boolean;
  onCredentials: (account: URAccount) => void;
  onAction: (account: URAccount, action: URAction) => void;
  onDelete: (account: URAccount) => void;
};

function AccountRow({ account, t, busy, onCredentials, onAction, onDelete }: AccountRowProps) {
  const a = account;
  const p = a.proxy;
  const status = accountStatusMeta(a.status, t);
  const pStatus = p ? proxyStatusMeta(p.status, t) : null;
  const node = p ? nodeStatusMeta(p, t) : null;
  const exits = uniqueExitIPs(p);
  const quotaPct =
    a.quota_start_bytes > 0 ? Math.min(100, Math.max(0, (a.quota_balance_bytes / a.quota_start_bytes) * 100)) : 0;
  const quotaClass =
    quotaPct <= 10 ? "ur-progress ur-progress-danger" : quotaPct <= 30 ? "ur-progress ur-progress-warn" : "ur-progress";

  return (
    <tr>
      <td>
        <div className="ur-cell-stack">
          <span className="ur-account-name">{a.network_name}</span>
          <span className="ur-mono ur-dim">{a.network_id}</span>
        </div>
      </td>
      <td>
        <div className="ur-cell-stack">
          <div className="ur-badge-row">
            <Badge variant={status.variant}>{status.label}</Badge>
          </div>
          {a.last_error ? (
            <span className="ur-error-text" title={a.last_error}>
              {a.last_error}
            </span>
          ) : null}
          <span className="ur-dim" title={formatDateTime(a.last_login_at || "")}>
            {t("登录 {{time}}", { time: formatRelativeTime(a.last_login_at) })}
          </span>
        </div>
      </td>
      <td>
        <div className="ur-cell-stack">
          <span>
            {a.quota_start_bytes > 0
              ? `${formatGiB(a.quota_balance_bytes)} / ${formatGiB(a.quota_start_bytes)} GiB`
              : t("额度未刷新")}
          </span>
          <div className={quotaClass} aria-label={t("当日额度")}>
            <span style={{ width: `${quotaPct}%` }} />
          </div>
          {a.quota_reset_at ? (
            <span className="ur-dim">{t("重置 {{time}}", { time: formatDateTime(a.quota_reset_at) })}</span>
          ) : null}
        </div>
      </td>
      <td>
        {!p ? (
          <span className="muted">{t("暂无代理")}</span>
        ) : (
          <div className="ur-cell-stack">
            <div className="ur-badge-row">
              {pStatus ? <Badge variant={pStatus.variant}>{pStatus.label}</Badge> : null}
              {node ? <Badge variant={node.variant}>{node.label}</Badge> : null}
            </div>
            <span>
              {p.location_name || t("Best available")}
              {p.pinned_provider_id ? ` · ${t("钉住 {{id}}", { id: shortId(p.pinned_provider_id) })}` : ""}
            </span>
            {exits.length > 0 ? (
              <div className="ur-exit-list">
                {exits.slice(0, 2).map((obs) => (
                  <span key={obs.ip} className="ur-exit-item">
                    <span className="ur-mono">{obs.ip}</span>
                    {obs.org ? ` · ${obs.org}` : ""}
                  </span>
                ))}
                {exits.length > 2 ? (
                  <span className="ur-dim">{t("另 {{count}} 个出口", { count: exits.length - 2 })}</span>
                ) : null}
              </div>
            ) : null}
            <span className="ur-dim">
              {t("检测 {{time}}", { time: formatRelativeTime(p.last_tested_at) })}
              {p.node_egress_ip ? ` · ${p.node_egress_ip}` : ""}
            </span>
            {p.last_test_error ? (
              <span className="ur-error-text" title={p.last_test_error}>
                {p.last_test_error}
              </span>
            ) : null}
            {p.node_last_error && p.node_last_error !== p.last_test_error ? (
              <span className="ur-error-text" title={p.node_last_error}>
                {p.node_last_error}
              </span>
            ) : null}
          </div>
        )}
      </td>
      <td>
        <div className="ur-actions">
          <Button size="sm" variant="secondary" onClick={() => onCredentials(a)} disabled={busy}>
            {t("凭据")}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => onAction(a, "refresh_login")} disabled={busy}>
            {t("刷新登录")}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => onAction(a, "test")} disabled={busy}>
            {t("测试")}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => onAction(a, "rotate")} disabled={busy}>
            {t("轮换")}
          </Button>
          <Button size="sm" variant="danger" onClick={() => onDelete(a)} disabled={busy}>
            {t("删除")}
          </Button>
        </div>
      </td>
    </tr>
  );
}

export function URNetworkPage() {
  const { t } = useI18n();
  const { toasts, showToast, dismissToast } = useToast();
  const queryClient = useQueryClient();

  const [form, setForm] = useState<ConfigForm | null>(null);
  const [locQuery, setLocQuery] = useState("");
  const [locResults, setLocResults] = useState<URLocation[]>([]);
  const [locSearching, setLocSearching] = useState(false);
  const [locError, setLocError] = useState("");
  const [createOpen, setCreateOpen] = useState(false);
  const [createCount, setCreateCount] = useState("1");
  const [credAccount, setCredAccount] = useState<URAccount | null>(null);
  const [deleteAccount, setDeleteAccount] = useState<URAccount | null>(null);

  const configQuery = useQuery({
    queryKey: ["urnetwork", "config"],
    queryFn: getURNetworkConfig,
    staleTime: 30_000,
    retry: false,
  });

  const accountsQuery = useQuery({
    queryKey: ["urnetwork", "accounts"],
    queryFn: listURNetworkAccounts,
    refetchInterval: 4000,
    staleTime: 0,
    retry: false,
  });

  const credentialsQuery = useQuery({
    queryKey: ["urnetwork", "credentials", credAccount?.network_id ?? ""],
    queryFn: () => getURNetworkCredentials(credAccount!.network_id),
    enabled: credAccount !== null,
    staleTime: 0,
    retry: false,
  });

  useEffect(() => {
    if (configQuery.data) {
      setForm(configToForm(configQuery.data));
    }
  }, [configQuery.data]);

  useEffect(() => {
    const q = locQuery.trim();
    if (!q) {
      setLocResults([]);
      setLocSearching(false);
      setLocError("");
      return;
    }
    const controller = new AbortController();
    const timer = window.setTimeout(async () => {
      setLocSearching(true);
      setLocError("");
      try {
        const list = await findURNetworkLocations(q, controller.signal);
        if (!controller.signal.aborted) {
          setLocResults(list.slice(0, 20));
        }
      } catch (error) {
        if (!controller.signal.aborted) {
          setLocResults([]);
          setLocError(formatApiErrorMessage(error, t));
        }
      } finally {
        if (!controller.signal.aborted) {
          setLocSearching(false);
        }
      }
    }, 300);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [locQuery, t]);

  const saveMutation = useMutation({
    mutationFn: updateURNetworkConfig,
    onSuccess: (data) => {
      queryClient.setQueryData(["urnetwork", "config"], data);
      setForm(configToForm(data));
      showToast("success", t("设置已保存"));
    },
    onError: (error) => showToast("error", formatApiErrorMessage(error, t)),
  });

  const createMutation = useMutation({
    mutationFn: createURNetworkAccounts,
    onSuccess: (result) => {
      void queryClient.invalidateQueries({ queryKey: ["urnetwork", "accounts"] });
      if (result.created.length > 0) {
        showToast("success", t("已创建 {{count}} 个账号", { count: result.created.length }));
      }
      if (result.error) {
        showToast("error", result.error);
      }
      if (result.created.length > 0) {
        setCreateOpen(false);
        setCreateCount("1");
      }
    },
    onError: (error) => showToast("error", formatApiErrorMessage(error, t)),
  });

  const actionMutation = useMutation({
    mutationFn: ({ networkId, action }: { networkId: string; action: URAction }) =>
      triggerURNetworkAction(networkId, action),
    onSuccess: (_data, vars) => {
      showToast("success", t("已提交：{{action}}", { action: actionLabel(vars.action, t) }));
      void queryClient.invalidateQueries({ queryKey: ["urnetwork", "accounts"] });
    },
    onError: (error) => showToast("error", formatApiErrorMessage(error, t)),
  });

  const deleteMutation = useMutation({
    mutationFn: (account: URAccount) => deleteURNetworkAccount(account.network_id),
    onSuccess: () => {
      showToast("success", t("账号已删除"));
      setDeleteAccount(null);
      void queryClient.invalidateQueries({ queryKey: ["urnetwork", "accounts"] });
    },
    onError: (error) => showToast("error", formatApiErrorMessage(error, t)),
  });

  const accounts = accountsQuery.data ?? [];
  const summary = useMemo(() => {
    let balance = 0;
    let start = 0;
    let activeProxyCount = 0;
    for (const a of accounts) {
      balance += a.quota_balance_bytes || 0;
      start += a.quota_start_bytes || 0;
      if (a.proxy && a.proxy.status === "active") {
        activeProxyCount += 1;
      }
    }
    return { balance, start, activeProxyCount };
  }, [accounts]);

  const updateForm = (patch: Partial<ConfigForm>) => {
    setForm((prev) => (prev ? { ...prev, ...patch } : prev));
  };

  const selectLocation = (loc: URLocation) => {
    updateForm({
      location_id: loc.location_id,
      location_name: loc.name,
      location_type: loc.location_type,
      country_code: loc.country_code || "",
    });
    setLocQuery("");
    setLocResults([]);
  };

  const clearLocation = () => {
    updateForm({ location_id: "", location_name: "", location_type: "", country_code: "" });
  };

  const saveSettings = () => {
    if (!form) {
      return;
    }
    const failure = Number(form.failure_threshold);
    const minMiB = Number(form.min_quota_mib);
    const maxAttempts = Number(form.max_attempts_per_rotation);
    if (
      !Number.isInteger(failure) ||
      !Number.isFinite(minMiB) ||
      minMiB < 0 ||
      !Number.isInteger(maxAttempts) ||
      maxAttempts < 0 ||
      failure < 1
    ) {
      showToast("error", t("请输入有效数字"));
      return;
    }
    const asns: number[] = [];
    for (const token of form.idc_asns.split(/[\s,]+/).filter(Boolean)) {
      const n = Number(token);
      if (!Number.isInteger(n) || n <= 0) {
        showToast("error", t("ASN 需为正整数，逗号分隔"));
        return;
      }
      asns.push(n);
    }
    const payload: URNetworkConfig = {
      enabled: form.enabled,
      location_id: form.location_id,
      location_name: form.location_name,
      location_type: form.location_type,
      country_code: form.country_code,
      pin_provider: form.pin_provider,
      test_interval: form.test_interval.trim(),
      quota_refresh_interval: form.quota_refresh_interval.trim(),
      login_refresh_interval: form.login_refresh_interval.trim(),
      failure_threshold: failure,
      min_quota_bytes: Math.round(minMiB * MIB),
      max_attempts_per_rotation: maxAttempts,
      probe_timeout: form.probe_timeout.trim(),
      probes: form.probes.trim(),
      use_scamalytics: form.use_scamalytics,
      idc_keywords: form.idc_keywords
        .split(/[\n,]+/)
        .map((v) => v.trim())
        .filter(Boolean),
      idc_asns: asns,
      signup_proxy: form.signup_proxy.trim(),
    };
    saveMutation.mutate(payload);
  };

  const submitCreate = () => {
    const count = Number(createCount);
    if (!Number.isInteger(count) || count < 1 || count > 100) {
      showToast("error", t("账号数量需在 1 到 100 之间"));
      return;
    }
    createMutation.mutate(count);
  };

  const copyText = async (text: string) => {
    if (!text) {
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      showToast("success", t("已复制"));
    } catch {
      showToast("error", t("复制失败"));
    }
  };

  const actionBusyAccountId = actionMutation.isPending ? actionMutation.variables?.networkId : undefined;
  const deleteBusyAccountId = deleteMutation.isPending ? deleteMutation.variables?.network_id : undefined;

  return (
    <section className="platform-page urnetwork-page">
      <header className="module-header">
        <div>
          <h2>{t("URnetwork")}</h2>
        </div>
        <div className="ur-header-actions">
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              void configQuery.refetch();
              void accountsQuery.refetch();
            }}
            disabled={accountsQuery.isFetching || configQuery.isFetching}
          >
            <RefreshCw size={16} className={accountsQuery.isFetching ? "spin" : undefined} />
            {t("刷新")}
          </Button>
          <Button size="sm" onClick={() => setCreateOpen(true)}>
            <Plus size={16} />
            {t("创建账号")}
          </Button>
        </div>
      </header>

      <ToastContainer toasts={toasts} onDismiss={dismissToast} />

      <div className="ur-stats-grid">
        <div className="ur-stat">
          <span>{t("账号总数")}</span>
          <strong>{accounts.length}</strong>
        </div>
        <div className="ur-stat">
          <span>{t("可用代理")}</span>
          <strong>{summary.activeProxyCount}</strong>
        </div>
        <div className="ur-stat">
          <span>{t("当日剩余流量")}</span>
          <strong>
            {formatGiB(summary.balance)}
            {summary.start > 0 ? <small>/ {formatGiB(summary.start)} GiB</small> : null}
          </strong>
        </div>
      </div>

      <Card className="platform-list-card">
        <div className="list-card-header">
          <div>
            <h3>{t("管理设置")}</h3>
          </div>
          <div className="ur-settings-actions">
            <Button size="sm" onClick={saveSettings} disabled={!form || saveMutation.isPending}>
              {saveMutation.isPending ? t("保存中...") : t("保存设置")}
            </Button>
          </div>
        </div>

        {configQuery.isLoading ? <p className="muted">{t("正在加载设置...")}</p> : null}
        {configQuery.isError ? (
          <div className="callout callout-error">
            <AlertTriangle size={14} />
            <span>{formatApiErrorMessage(configQuery.error, t)}</span>
          </div>
        ) : null}

        {form ? (
          <div className="form-grid ur-settings-grid">
            <div className="ur-switch-item field-span-2">
              <div className="ur-switch-copy">
                <label className="field-label" htmlFor="ur-enabled">
                  {t("自动管理")}
                </label>
              </div>
              <Switch
                id="ur-enabled"
                checked={form.enabled}
                onChange={(event) => updateForm({ enabled: event.target.checked })}
              />
            </div>

            <div className="ur-switch-item field-span-2">
              <div className="ur-switch-copy">
                <label className="field-label" htmlFor="ur-pin">
                  {t("钉住单一提供商")}
                </label>
              </div>
              <Switch
                id="ur-pin"
                checked={form.pin_provider}
                onChange={(event) => updateForm({ pin_provider: event.target.checked })}
              />
            </div>

            <div className="field-group field-span-2">
              <label className="field-label">{t("代理区域")}</label>
              <div className="ur-location-current">
                <span>
                  {form.location_id
                    ? `${form.location_name || t("已选择区域")} · ${form.location_type || ""} ${form.country_code.toUpperCase()}`
                    : t("Best available")}
                </span>
                {form.location_id ? (
                  <Button size="sm" variant="ghost" onClick={clearLocation}>
                    {t("清除")}
                  </Button>
                ) : null}
              </div>
              <div className="ur-location-search">
                <Input
                  value={locQuery}
                  onChange={(event) => setLocQuery(event.target.value)}
                  placeholder={t("搜索国家/地区/城市")}
                  autoComplete="off"
                />
              </div>
              {locSearching ? <p className="ur-field-hint">{t("搜索中...")}</p> : null}
              {locError ? <p className="field-error">{locError}</p> : null}
              {locResults.length > 0 ? (
                <div className="ur-location-results">
                  {locResults.map((loc) => (
                    <button
                      key={loc.location_id}
                      type="button"
                      className="ur-location-option"
                      onClick={() => selectLocation(loc)}
                    >
                      <span>
                        {loc.name}
                        <span className="ur-dim">
                          {" "}
                          · {loc.location_type} · {(loc.country_code || "").toUpperCase()}
                        </span>
                      </span>
                      <small>
                        {t("{{count}} 个提供商", { count: loc.provider_count })} · {shortId(loc.location_id)}
                      </small>
                    </button>
                  ))}
                </div>
              ) : null}
            </div>

            <div className="field-group">
              <label className="field-label" htmlFor="ur-test-interval">
                {t("测试间隔")}
              </label>
              <Input
                id="ur-test-interval"
                value={form.test_interval}
                onChange={(event) => updateForm({ test_interval: event.target.value })}
                placeholder="5m"
              />
            </div>
            <div className="field-group">
              <label className="field-label" htmlFor="ur-login-interval">
                {t("登录维持间隔")}
              </label>
              <Input
                id="ur-login-interval"
                value={form.login_refresh_interval}
                onChange={(event) => updateForm({ login_refresh_interval: event.target.value })}
                placeholder="12h"
              />
            </div>
            <div className="field-group">
              <label className="field-label" htmlFor="ur-quota-interval">
                {t("额度刷新间隔")}
              </label>
              <Input
                id="ur-quota-interval"
                value={form.quota_refresh_interval}
                onChange={(event) => updateForm({ quota_refresh_interval: event.target.value })}
                placeholder="5m"
              />
            </div>
            <div className="field-group">
              <label className="field-label" htmlFor="ur-failure-threshold">
                {t("失败阈值")}
              </label>
              <Input
                id="ur-failure-threshold"
                type="number"
                min={1}
                max={100}
                value={form.failure_threshold}
                onChange={(event) => updateForm({ failure_threshold: event.target.value })}
              />
            </div>
            <div className="field-group">
              <label className="field-label" htmlFor="ur-min-quota">
                {t("最低额度 (MiB)")}
              </label>
              <Input
                id="ur-min-quota"
                type="number"
                min={0}
                step="0.1"
                value={form.min_quota_mib}
                onChange={(event) => updateForm({ min_quota_mib: event.target.value })}
              />
            </div>
            <div className="field-group">
              <label className="field-label" htmlFor="ur-max-attempts">
                {t("最大轮换次数（0=不限）")}
              </label>
              <Input
                id="ur-max-attempts"
                type="number"
                min={0}
                value={form.max_attempts_per_rotation}
                onChange={(event) => updateForm({ max_attempts_per_rotation: event.target.value })}
              />
            </div>

            <details className="ur-advanced field-span-2">
              <summary>{t("高级设置")}</summary>
              <div className="form-grid">
                <div className="field-group field-span-2">
                  <label className="field-label" htmlFor="ur-signup-proxy">
                    {t("注册出口代理 (signup_proxy)")}
                  </label>
                  <Input
                    id="ur-signup-proxy"
                    value={form.signup_proxy}
                    onChange={(event) => updateForm({ signup_proxy: event.target.value })}
                    placeholder="http://127.0.0.1:2260"
                  />
                </div>
                <div className="field-group">
                  <label className="field-label" htmlFor="ur-probes">
                    {t("探测端点")}
                  </label>
                  <Input
                    id="ur-probes"
                    value={form.probes}
                    onChange={(event) => updateForm({ probes: event.target.value })}
                    placeholder="myip,ipinfo,ipwhois"
                  />
                </div>
                <div className="field-group">
                  <label className="field-label" htmlFor="ur-probe-timeout">
                    {t("探测超时")}
                  </label>
                  <Input
                    id="ur-probe-timeout"
                    value={form.probe_timeout}
                    onChange={(event) => updateForm({ probe_timeout: event.target.value })}
                    placeholder="20s"
                  />
                </div>
                <div className="ur-switch-item field-span-2">
                  <div className="ur-switch-copy">
                    <label className="field-label" htmlFor="ur-scamalytics">
                      {t("使用 Scamalytics 机房判定")}
                    </label>
                  </div>
                  <Switch
                    id="ur-scamalytics"
                    checked={form.use_scamalytics}
                    onChange={(event) => updateForm({ use_scamalytics: event.target.checked })}
                  />
                </div>
                <div className="field-group">
                  <label className="field-label" htmlFor="ur-idc-keywords">
                    {t("额外机房关键词")}
                  </label>
                  <Input
                    id="ur-idc-keywords"
                    value={form.idc_keywords}
                    onChange={(event) => updateForm({ idc_keywords: event.target.value })}
                    placeholder="hosting, datacenter"
                  />
                </div>
                <div className="field-group">
                  <label className="field-label" htmlFor="ur-idc-asns">
                    {t("额外机房 ASN")}
                  </label>
                  <Input
                    id="ur-idc-asns"
                    value={form.idc_asns}
                    onChange={(event) => updateForm({ idc_asns: event.target.value })}
                    placeholder="64500, 64501"
                  />
                </div>
              </div>
            </details>
          </div>
        ) : null}
      </Card>

      <Card className="platform-cards-container subscriptions-table-card">
        <div className="list-card-header">
          <div>
            <h3>{t("账号与代理")}</h3>
          </div>
        </div>

        {accountsQuery.isLoading ? <p className="muted">{t("正在加载账号...")}</p> : null}
        {accountsQuery.isError ? (
          <div className="callout callout-error">
            <AlertTriangle size={14} />
            <span>{formatApiErrorMessage(accountsQuery.error, t)}</span>
          </div>
        ) : null}
        {!accountsQuery.isLoading && !accountsQuery.isError && accounts.length === 0 ? (
          <div className="empty-box">
            <p>{t("还没有 URnetwork 账号")}</p>
            <Button size="sm" onClick={() => setCreateOpen(true)}>
              <Plus size={16} />
              {t("创建账号")}
            </Button>
          </div>
        ) : null}
        {accounts.length > 0 ? (
          <div className="ur-table-wrap">
            <table className="ur-table">
              <thead>
                <tr>
                  <th>{t("账号")}</th>
                  <th>{t("状态")}</th>
                  <th>{t("当日额度")}</th>
                  <th>{t("当前代理")}</th>
                  <th>{t("操作")}</th>
                </tr>
              </thead>
              <tbody>
                {accounts.map((account) => (
                  <AccountRow
                    key={account.network_id}
                    account={account}
                    t={t}
                    busy={
                      actionBusyAccountId === account.network_id ||
                      deleteBusyAccountId === account.network_id ||
                      deleteMutation.isPending
                    }
                    onCredentials={(acct) => setCredAccount(acct)}
                    onAction={(acct, action) => actionMutation.mutate({ networkId: acct.network_id, action })}
                    onDelete={(acct) => setDeleteAccount(acct)}
                  />
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </Card>

      {createOpen ? (
        <div
          className="modal-overlay"
          role="dialog"
          aria-modal="true"
          aria-label={t("创建账号")}
          onClick={() => {
            if (!createMutation.isPending) {
              setCreateOpen(false);
            }
          }}
        >
          <Card className="modal-card ur-modal" onClick={(event) => event.stopPropagation()}>
            <div className="modal-header">
              <h3>{t("创建 Instant Account")}</h3>
              <Button
                variant="ghost"
                size="sm"
                aria-label={t("关闭")}
                onClick={() => setCreateOpen(false)}
                disabled={createMutation.isPending}
              >
                <X size={16} />
              </Button>
            </div>
            <div className="ur-modal-body">
              <div className="field-group">
                <label className="field-label" htmlFor="ur-create-count">
                  {t("账号数量")}
                </label>
                <Input
                  id="ur-create-count"
                  type="number"
                  min={1}
                  max={100}
                  value={createCount}
                  onChange={(event) => setCreateCount(event.target.value)}
                />
                <p className="ur-field-hint">
                  {t("同一出口 /29 每 24 小时最多 5 个；超出请在高级设置中配置 signup_proxy。")}
                </p>
              </div>
              {createMutation.isError ? (
                <div className="callout callout-error">
                  <AlertTriangle size={14} />
                  <span>{formatApiErrorMessage(createMutation.error, t)}</span>
                </div>
              ) : null}
            </div>
            <div className="ur-modal-footer">
              <Button variant="secondary" onClick={() => setCreateOpen(false)} disabled={createMutation.isPending}>
                {t("取消")}
              </Button>
              <Button onClick={submitCreate} disabled={createMutation.isPending}>
                {createMutation.isPending ? t("创建中...") : t("创建")}
              </Button>
            </div>
          </Card>
        </div>
      ) : null}

      {credAccount ? (
        <div
          className="modal-overlay"
          role="dialog"
          aria-modal="true"
          aria-label={t("账号凭据")}
          onClick={() => setCredAccount(null)}
        >
          <Card className="modal-card ur-modal" onClick={(event) => event.stopPropagation()}>
            <div className="modal-header">
              <h3>{t("账号凭据")}</h3>
              <Button variant="ghost" size="sm" aria-label={t("关闭")} onClick={() => setCredAccount(null)}>
                <X size={16} />
              </Button>
            </div>
            <div className="ur-modal-body">
              <div className="callout callout-warning">
                <AlertTriangle size={14} />
                <span>{t("以下凭据可控制账号与代理流量，请妥善保管。")}</span>
              </div>
              {credentialsQuery.isLoading ? <p className="muted">{t("正在加载凭据...")}</p> : null}
              {credentialsQuery.isError ? (
                <div className="callout callout-error">
                  <AlertTriangle size={14} />
                  <span>{formatApiErrorMessage(credentialsQuery.error, t)}</span>
                </div>
              ) : null}
              {credentialsQuery.data ? (
                <>
                  <div className="ur-cred-item">
                    <div className="ur-cred-head">
                      <strong>{t("24 词恢复短语")}</strong>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => void copyText(credentialsQuery.data.seedphrase)}
                      >
                        <Copy size={14} />
                        {t("复制")}
                      </Button>
                    </div>
                    <div className="ur-cred-box ur-mono">{credentialsQuery.data.seedphrase}</div>
                  </div>
                  <div className="ur-cred-item">
                    <div className="ur-cred-head">
                      <strong>{t("登录 JWT")}</strong>
                      <Button size="sm" variant="ghost" onClick={() => void copyText(credentialsQuery.data.by_jwt)}>
                        <Copy size={14} />
                        {t("复制")}
                      </Button>
                    </div>
                    <div className="ur-cred-box ur-mono">{credentialsQuery.data.by_jwt}</div>
                  </div>
                  <div className="ur-cred-item">
                    <div className="ur-cred-head">
                      <strong>{t("长期 API Key")}</strong>
                      <Button size="sm" variant="ghost" onClick={() => void copyText(credentialsQuery.data.api_key)}>
                        <Copy size={14} />
                        {t("复制")}
                      </Button>
                    </div>
                    <div className="ur-cred-box ur-mono">{credentialsQuery.data.api_key || "-"}</div>
                  </div>
                  {credentialsQuery.data.proxy_url ? (
                    <div className="ur-cred-item">
                      <div className="ur-cred-head">
                        <strong>{t("当前代理 URL")}</strong>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => void copyText(credentialsQuery.data.proxy_url || "")}
                        >
                          <Copy size={14} />
                          {t("复制")}
                        </Button>
                      </div>
                      <div className="ur-cred-box ur-mono">{credentialsQuery.data.proxy_url}</div>
                    </div>
                  ) : null}
                </>
              ) : null}
            </div>
            <div className="ur-modal-footer">
              <Button variant="secondary" onClick={() => setCredAccount(null)}>
                {t("关闭")}
              </Button>
            </div>
          </Card>
        </div>
      ) : null}

      {deleteAccount ? (
        <div
          className="modal-overlay"
          role="dialog"
          aria-modal="true"
          aria-label={t("删除账号")}
          onClick={() => {
            if (!deleteMutation.isPending) {
              setDeleteAccount(null);
            }
          }}
        >
          <Card className="modal-card ur-modal ur-modal-sm" onClick={(event) => event.stopPropagation()}>
            <div className="modal-header">
              <h3>{t("删除账号")}</h3>
              <Button
                variant="ghost"
                size="sm"
                aria-label={t("关闭")}
                onClick={() => setDeleteAccount(null)}
                disabled={deleteMutation.isPending}
              >
                <X size={16} />
              </Button>
            </div>
            <div className="ur-modal-body">
              <p>
                {t("确认删除账号 {{name}}？其代理会同时从 Resin 节点池与 URnetwork 移除。", {
                  name: deleteAccount.network_name,
                })}
              </p>
            </div>
            <div className="ur-modal-footer">
              <Button variant="secondary" onClick={() => setDeleteAccount(null)} disabled={deleteMutation.isPending}>
                {t("取消")}
              </Button>
              <Button variant="danger" onClick={() => deleteMutation.mutate(deleteAccount)} disabled={deleteMutation.isPending}>
                <Trash2 size={14} />
                {deleteMutation.isPending ? t("删除中...") : t("删除")}
              </Button>
            </div>
          </Card>
        </div>
      ) : null}
    </section>
  );
}
