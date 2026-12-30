import { FormEvent, useState } from "react";
import { ago, api, TeamServer } from "../api";
import { Loading, Modal, useLoad, useToast } from "../ui";

export default function TeamServers({ eid }: { eid: number }) {
  const { data, error, reload } = useLoad(() => api<TeamServer[]>(`/api/engagements/${eid}/teamservers`), [eid], 5000);
  const [edit, setEdit] = useState<TeamServer | "new" | null>(null);
  const [testing, setTesting] = useState<number | null>(null);
  const toast = useToast();
  const test = async (t: TeamServer) => {
    setTesting(t.id);
    try {
      const r = await api<{ ok: boolean; error?: string; fingerprint?: string; log_files?: number; note?: string }>(`/api/teamservers/${t.id}/test`, { method: "POST" });
      if (r.ok) toast(`Connected. ${r.log_files} log files found. Host key ${r.fingerprint}${r.note ? ". " + r.note : ""}`);
      else toast(r.error || "Failed", true);
    } finally { setTesting(null); }
  };
  const poll = async (t: TeamServer) => { await api(`/api/teamservers/${t.id}/poll`, { method: "POST" }); toast("Poll queued; the worker picks it up within a few seconds"); reload(); };
  const toggle = async (t: TeamServer) => { await api(`/api/teamservers/${t.id}`, { method: "PATCH", body: { enabled: !t.enabled } }); reload(); };
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Team servers</h1>
          <div className="sub">Cobalt Strike logs are pulled read-only over SFTP and parsed incrementally. Use a low-privilege account that can read the logs directory.</div>
        </div>
        <button className="btn primary" onClick={() => setEdit("new")}>Add team server</button>
      </div>
      {!data ? <Loading error={error} /> : data.length === 0 ? <div className="panel empty">No team servers configured.</div> : (
        <div className="panel table-wrap">
          <table>
            <thead><tr><th>Name</th><th>Connection</th><th>Logs</th><th>Host key</th><th>Last poll</th><th>Status</th><th /></tr></thead>
            <tbody>
              {data.map((t) => (
                <tr key={t.id}>
                  <td><b>{t.name}</b>{!t.enabled && <span className="badge" style={{ marginLeft: 6 }}>disabled</span>}</td>
                  <td className="mono">{t.username}@{t.host}:{t.port}<div className="dim" style={{ fontSize: 11 }}>{t.auth_type}{t.has_secret ? "" : " · no credential!"}</div></td>
                  <td className="mono muted">{t.log_path}<div className="dim" style={{ fontSize: 11 }}>every {t.poll_interval}s · {t.log_timezone}</div></td>
                  <td className="mono muted" style={{ fontSize: 11, maxWidth: 220, wordBreak: "break-all" }}>{t.host_key_fingerprint || <span className="badge amber">pinned on first poll</span>}</td>
                  <td className="muted">{t.poll_requested ? "queued…" : ago(t.last_polled_at)}</td>
                  <td style={{ fontSize: 12, maxWidth: 320, color: t.last_status?.startsWith("ERROR") ? "var(--red)" : "var(--muted)" }}>{t.last_status || "—"}</td>
                  <td style={{ whiteSpace: "nowrap" }}>
                    <button className="btn ghost sm" disabled={testing === t.id} onClick={() => test(t)}>{testing === t.id ? "testing…" : "test"}</button>
                    <button className="btn ghost sm" onClick={() => poll(t)}>poll now</button>
                    <button className="btn ghost sm" onClick={() => toggle(t)}>{t.enabled ? "disable" : "enable"}</button>
                    <button className="btn ghost sm" onClick={() => setEdit(t)}>edit</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {edit && <TsForm eid={eid} ts={edit === "new" ? null : edit} onClose={() => { setEdit(null); reload(); }} />}
    </div>
  );
}

function TsForm({ eid, ts, onClose }: { eid: number; ts: TeamServer | null; onClose: () => void }) {
  const toast = useToast();
  const [f, setF] = useState({
    name: ts?.name || "", host: ts?.host || "", port: ts?.port || 22, username: ts?.username || "", auth_type: ts?.auth_type || "key",
    secret: "", key_passphrase: "", host_key_fingerprint: ts?.host_key_fingerprint || "", log_path: ts?.log_path || "/opt/cobaltstrike/logs",
    log_timezone: ts?.log_timezone || "UTC", poll_interval: ts?.poll_interval || 300,
  });
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: k === "port" || k === "poll_interval" ? Number(e.target.value) : e.target.value });
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const body: Record<string, unknown> = { ...f };
    if (!f.secret) delete body.secret;
    if (!f.key_passphrase) delete body.key_passphrase;
    try {
      if (ts) await api(`/api/teamservers/${ts.id}`, { method: "PATCH", body });
      else await api(`/api/engagements/${eid}/teamservers`, { body });
      onClose();
    } catch (ex) { toast((ex as Error).message, true); }
  };
  const del = async () => {
    if (!ts || !confirm("Remove this team server? Already-collected events are kept.")) return;
    await api(`/api/teamservers/${ts.id}`, { method: "DELETE" });
    onClose();
  };
  return (
    <Modal title={ts ? `Edit ${ts.name}` : "Add team server"} onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        <div className="row">
          <label className="field grow">Name<input value={f.name} onChange={set("name")} placeholder="ts-prod-1" /></label>
          <label className="field grow">Host<input value={f.host} onChange={set("host")} placeholder="10.20.0.5" /></label>
          <label className="field" style={{ width: 90 }}>Port<input type="number" value={f.port} onChange={set("port")} /></label>
        </div>
        <div className="row">
          <label className="field grow">SSH user<input value={f.username} onChange={set("username")} /></label>
          <label className="field">Auth<select value={f.auth_type} onChange={set("auth_type")}><option value="key">Private key</option><option value="password">Password</option></select></label>
        </div>
        {f.auth_type === "key" ? (
          <>
            <label className="field">Private key (OpenSSH / PEM){ts?.has_secret && " — leave blank to keep the stored key"}
              <textarea rows={5} value={f.secret} onChange={set("secret")} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" />
            </label>
            <label className="field">Key passphrase (optional)<input type="password" value={f.key_passphrase} onChange={set("key_passphrase")} /></label>
          </>
        ) : (
          <label className="field">Password{ts?.has_secret && " — leave blank to keep"}<input type="password" value={f.secret} onChange={set("secret")} /></label>
        )}
        <label className="field">Host key fingerprint (SHA256:…) — blank = trust on first connection
          <input value={f.host_key_fingerprint} onChange={set("host_key_fingerprint")} placeholder="ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub" />
        </label>
        <div className="row">
          <label className="field grow">Logs directory<input value={f.log_path} onChange={set("log_path")} /></label>
          <label className="field">Log timezone<input value={f.log_timezone} onChange={set("log_timezone")} style={{ width: 120 }} /></label>
          <label className="field">Poll every (s)<input type="number" min={30} value={f.poll_interval} onChange={set("poll_interval")} style={{ width: 100 }} /></label>
        </div>
        <div className="muted" style={{ fontSize: 12 }}>Credentials are encrypted at rest with the server secret key and never returned by the API.</div>
        <div className="row">
          {ts && <button type="button" className="btn danger" onClick={del}>Remove</button>}
          <span className="grow" /><button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button className="btn primary" disabled={!f.name || !f.host || !f.username || (!ts && !f.secret)}>Save</button>
        </div>
      </form>
    </Modal>
  );
}
