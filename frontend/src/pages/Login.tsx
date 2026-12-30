import { FormEvent, useState } from "react";
import { api, setToken, User } from "../api";

export default function Login({ onLogin }: { onLogin: (u: User) => void }) {
  const [username, setU] = useState("");
  const [password, setP] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      const r = await api<{ token: string; user: User }>("/api/auth/login", { body: { username, password } });
      setToken(r.token);
      onLogin(r.user);
    } catch (ex) {
      setErr((ex as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="login-wrap">
      <form className="panel login stack" onSubmit={submit}>
        <div>
          <h1>Fieldnotes</h1>
          <div className="muted" style={{ fontSize: 13 }}>Assessment documentation</div>
        </div>
        <label className="field">Username<input autoFocus value={username} onChange={(e) => setU(e.target.value)} /></label>
        <label className="field">Password<input type="password" value={password} onChange={(e) => setP(e.target.value)} /></label>
        {err && <div style={{ color: "var(--red)", fontSize: 13 }}>{err}</div>}
        <button className="btn primary" disabled={busy || !username || !password}>{busy ? "Signing in…" : "Sign in"}</button>
      </form>
    </div>
  );
}
