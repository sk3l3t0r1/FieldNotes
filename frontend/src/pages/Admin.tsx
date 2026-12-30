import { FormEvent, useState } from "react";
import { api, User } from "../api";
import { Loading, useAuth, useLoad, useToast } from "../ui";

export default function Admin() {
  const { user } = useAuth();
  return (
    <div className="page" style={{ maxWidth: 900 }}>
      <div className="page-head"><h1>Account</h1></div>
      <div className="stack">
        <PasswordPanel />
        {user?.is_admin && <UsersPanel />}
      </div>
    </div>
  );
}

function PasswordPanel() {
  const [cur, setCur] = useState("");
  const [nw, setNw] = useState("");
  const toast = useToast();
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    try { await api("/api/auth/password", { body: { current_password: cur, new_password: nw } }); toast("Password changed"); setCur(""); setNw(""); }
    catch (ex) { toast((ex as Error).message, true); }
  };
  return (
    <form className="panel" onSubmit={submit}>
      <div className="panel-head"><h3>Change password</h3></div>
      <div className="panel-body row">
        <label className="field grow">Current<input type="password" value={cur} onChange={(e) => setCur(e.target.value)} /></label>
        <label className="field grow">New (min 8)<input type="password" value={nw} onChange={(e) => setNw(e.target.value)} /></label>
        <button className="btn primary" style={{ alignSelf: "flex-end" }} disabled={!cur || nw.length < 8}>Change</button>
      </div>
    </form>
  );
}

function UsersPanel() {
  const { data, error, reload } = useLoad(() => api<User[]>("/api/users"), []);
  const [f, setF] = useState({ username: "", display_name: "", password: "", is_admin: false });
  const toast = useToast();
  const add = async (e: FormEvent) => {
    e.preventDefault();
    try { await api("/api/users", { body: f }); setF({ username: "", display_name: "", password: "", is_admin: false }); reload(); }
    catch (ex) { toast((ex as Error).message, true); }
  };
  const patch = async (u: User, body: Partial<User> & { password?: string }) => {
    try { await api(`/api/users/${u.id}`, { method: "PATCH", body }); reload(); } catch (ex) { toast((ex as Error).message, true); }
  };
  return (
    <div className="panel">
      <div className="panel-head"><h3>Users</h3></div>
      {!data ? <Loading error={error} /> : (
        <table>
          <thead><tr><th>Username</th><th>Name</th><th>Role</th><th>Status</th><th /></tr></thead>
          <tbody>{data.map((u) => (
            <tr key={u.id}>
              <td className="mono">{u.username}</td><td>{u.display_name}</td>
              <td>{u.is_admin ? <span className="badge amber">admin</span> : <span className="badge">operator</span>}</td>
              <td>{u.is_active ? "active" : <span className="muted">disabled</span>}</td>
              <td style={{ whiteSpace: "nowrap" }}>
                <button className="btn ghost sm" onClick={() => { const p = prompt(`New password for ${u.username} (min 8 chars)`); if (p) patch(u, { password: p }); }}>reset password</button>
                <button className="btn ghost sm" onClick={() => patch(u, { is_admin: !u.is_admin })}>{u.is_admin ? "make operator" : "make admin"}</button>
                <button className="btn ghost sm" onClick={() => patch(u, { is_active: !u.is_active })}>{u.is_active ? "disable" : "enable"}</button>
              </td>
            </tr>
          ))}</tbody>
        </table>
      )}
      <form className="panel-body row" onSubmit={add} style={{ borderTop: "1px solid var(--line)" }}>
        <label className="field">Username<input value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} /></label>
        <label className="field">Display name<input value={f.display_name} onChange={(e) => setF({ ...f, display_name: e.target.value })} /></label>
        <label className="field">Password<input type="password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} /></label>
        <label className="check" style={{ alignSelf: "flex-end", paddingBottom: 8 }}><input type="checkbox" checked={f.is_admin} onChange={(e) => setF({ ...f, is_admin: e.target.checked })} /> admin</label>
        <button className="btn primary" style={{ alignSelf: "flex-end" }} disabled={!f.username || f.password.length < 8}>Add user</button>
      </form>
    </div>
  );
}
