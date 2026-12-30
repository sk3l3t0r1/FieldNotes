// Thin fetch wrapper + shared types.

export type User = { id: number; username: string; display_name: string | null; is_admin: boolean; is_active: boolean; has_api_key: boolean };
export type Engagement = {
  id: number; name: string; slug: string; client: string | null; kind: string;
  start_date: string | null; end_date: string | null; notes: string | null;
  operator_hosts: string[]; created_at: string; inbox_path: string;
  computers?: number; events?: number;
  stats?: Record<string, number>;
};
export type ComputerSummary = {
  id: number; hostname: string | null; fqdn: string | null; domain: string | null;
  os_name: string | null; os_version: string | null; os_build: string | null; arch: string | null; kernel: string | null;
  ips: string[]; macs: string[]; tags: string[]; compromised: boolean;
  first_seen: string | null; last_seen: string | null;
  ports?: number; software?: number; events?: number; beacons?: number;
};
export type Proc = { pid?: number; ppid?: number; name?: string; user?: string; arch?: string; session?: string; cmdline?: string };
export type ComputerDetail = ComputerSummary & {
  engagement_id: number; notes: string | null; extra: Record<string, unknown>;
  addresses: { id: number; ip: string | null; mac: string | null; interface: string | null; netmask: string | null; gateway: string | null; dns_servers: string[]; last_seen: string | null }[];
  ports: { port: number; proto: string; state: string | null; service: string | null; version: string | null; last_seen: string | null }[];
  software: { id: number; name: string; version: string | null; vendor: string | null; method: string | null; last_seen: string | null }[];
  process_snapshots: { id: number; captured_at: string | null; method: string; count: number }[];
  processes: Proc[];
  beacons: { beacon_id: string; session_type: string; user: string | null; process: string | null; pid: number | null; arch: string | null; internal_ip: string | null; external_ip: string | null; first_seen: string | null; last_seen: string | null }[];
};
export type TEvent = {
  id: number; computer_id: number | null; source_file_id: number | null; ts: string; ts_precision: string;
  source: string; event_type: string; operator: string | null; beacon_id: string | null; hostname: string | null;
  ip: string | null; user: string | null; process: string | null; pid: number | null; command: string | null;
  message: string | null; output: string | null; mitre: string[]; line_no: number | null; flagged: boolean; analyst_note: string | null;
};
export type Cmd = {
  id: number; source_file_id: number; computer_id: number | null; operator: string | null; shell_host: string | null;
  shell_user: string | null; cwd: string | null; prompt_kind: string | null; target: string | null; command: string;
  output: string | null; output_lines: number; ts: string | null; ts_precision: string | null; line_no: number;
};
export type Source = {
  id: number; kind: string; origin: string; filename: string; remote_path: string | null; size: number;
  operator: string | null; status: string; error: string | null; stats: Record<string, unknown>;
  teamserver_id: number | null; has_timing: boolean; created_at: string; processed_at: string | null; duplicate?: boolean;
};
export type TeamServer = {
  id: number; engagement_id: number; name: string; host: string; port: number; username: string; auth_type: string;
  has_secret: boolean; host_key_fingerprint: string | null; log_path: string; log_timezone: string; poll_interval: number;
  enabled: boolean; last_polled_at: string | null; last_status: string | null; poll_requested: boolean;
};
export type Observation = { id: number; kind: string; summary: string | null; data: Record<string, unknown>; command: string | null; line_no: number | null; observed_at: string | null; source_file_id: number | null; source_filename: string | null };

const TOKEN_KEY = "fieldnotes.token";

export function getToken(): string | null {
  try { return localStorage.getItem(TOKEN_KEY); } catch { return null; }
}
export function setToken(t: string | null) {
  try { if (t) localStorage.setItem(TOKEN_KEY, t); else localStorage.removeItem(TOKEN_KEY); } catch { /* ignore */ }
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, msg: string) { super(msg); this.status = status; }
}

type Params = Record<string, string | number | boolean | undefined | null | string[]>;

export function qs(p?: Params): string {
  if (!p) return "";
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(p)) {
    if (v === undefined || v === null || v === "" || v === false) continue;
    if (Array.isArray(v)) v.forEach((x) => u.append(k, x));
    else u.append(k, String(v));
  }
  const s = u.toString();
  return s ? "?" + s : "";
}

let onUnauthorized: () => void = () => {};
export function setUnauthorizedHandler(fn: () => void) { onUnauthorized = fn; }

export async function api<T = unknown>(path: string, opts: { method?: string; body?: unknown; params?: Params; form?: FormData } = {}): Promise<T> {
  const headers: Record<string, string> = {};
  const t = getToken();
  if (t) headers["Authorization"] = `Bearer ${t}`;
  let body: BodyInit | undefined;
  if (opts.form) body = opts.form;
  else if (opts.body !== undefined) { headers["Content-Type"] = "application/json"; body = JSON.stringify(opts.body); }
  const res = await fetch(path + qs(opts.params), { method: opts.method || (body ? "POST" : "GET"), headers, body });
  if (res.status === 401) { onUnauthorized(); throw new ApiError(401, "Not authenticated"); }
  if (!res.ok) {
    let msg = res.statusText;
    try { const j = await res.json(); msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); } catch { /* ignore */ }
    throw new ApiError(res.status, msg);
  }
  const ct = res.headers.get("content-type") || "";
  return (ct.includes("application/json") ? res.json() : res.text()) as Promise<T>;
}

/** Download an authenticated file (exports, raw logs). */
export async function download(path: string, params?: Params, fallbackName = "export") {
  const res = await fetch(path + qs(params), { headers: { Authorization: `Bearer ${getToken() || ""}` } });
  if (!res.ok) throw new ApiError(res.status, "Download failed");
  const cd = res.headers.get("content-disposition") || "";
  const m = /filename="?([^"]+)"?/.exec(cd);
  const blob = await res.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = m ? m[1] : fallbackName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

// ---------------------------------------------------------------- formatting
export function fmtTime(iso: string | null | undefined, withDate = true): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  const p = (n: number) => String(n).padStart(2, "0");
  const t = `${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())}`;
  return withDate ? `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ${t}` : t;
}
export function fmtDay(iso: string): string {
  const d = new Date(iso);
  return d.toLocaleDateString(undefined, { weekday: "short", year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });
}
export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}
export function ago(iso: string | null): string {
  if (!iso) return "never";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return `${Math.round(s)}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}
