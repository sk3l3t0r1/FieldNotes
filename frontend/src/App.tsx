import { useCallback, useEffect, useState } from "react";
import { Navigate, NavLink, Route, Routes, useLocation, useNavigate, useParams } from "react-router-dom";
import { api, Engagement, getToken, setToken, setUnauthorizedHandler, User } from "./api";
import { AuthCtx, Loading, useAuth, useLoad } from "./ui";
import Login from "./pages/Login";
import Engagements from "./pages/Engagements";
import Overview from "./pages/Overview";
import Computers from "./pages/Computers";
import ComputerPage from "./pages/ComputerPage";
import Timeline from "./pages/Timeline";
import Commands from "./pages/Commands";
import Ingest from "./pages/Ingest";
import TeamServers from "./pages/TeamServers";
import Settings from "./pages/Settings";
import Admin from "./pages/Admin";

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [checked, setChecked] = useState(false);
  const nav = useNavigate();

  const logout = useCallback(() => {
    setToken(null);
    setUser(null);
    nav("/login");
  }, [nav]);

  const refresh = useCallback(() => {
    if (!getToken()) { setChecked(true); return; }
    api<User>("/api/auth/me").then(setUser).catch(() => setUser(null)).finally(() => setChecked(true));
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => { setToken(null); setUser(null); });
    refresh();
  }, [refresh]);

  if (!checked) return <Loading />;
  return (
    <AuthCtx.Provider value={{ user, logout, refresh }}>
      <Routes>
        <Route path="/login" element={user ? <Navigate to="/" /> : <Login onLogin={(u) => setUser(u)} />} />
        <Route path="*" element={user ? <Shell /> : <Navigate to="/login" />} />
      </Routes>
    </AuthCtx.Provider>
  );
}

function Shell() {
  const loc = useLocation();
  const m = /^\/e\/(\d+)/.exec(loc.pathname);
  const eid = m ? Number(m[1]) : null;
  return (
    <div className="shell">
      <Sidebar eid={eid} />
      <main className="main">
        <Routes>
          <Route path="/" element={<Engagements />} />
          <Route path="/admin" element={<Admin />} />
          <Route path="/e/:eid/*" element={<EngagementRoutes />} />
          <Route path="*" element={<div className="page empty">Not found</div>} />
        </Routes>
      </main>
    </div>
  );
}

function EngagementRoutes() {
  const eid = Number(useParams().eid);
  return (
    <Routes>
      <Route path="" element={<Overview eid={eid} />} />
      <Route path="computers" element={<Computers eid={eid} />} />
      <Route path="computers/:cid" element={<ComputerPage eid={eid} />} />
      <Route path="timeline" element={<Timeline eid={eid} />} />
      <Route path="commands" element={<Commands eid={eid} />} />
      <Route path="ingest" element={<Ingest eid={eid} />} />
      <Route path="teamservers" element={<TeamServers eid={eid} />} />
      <Route path="settings" element={<Settings eid={eid} />} />
    </Routes>
  );
}

function Sidebar({ eid }: { eid: number | null }) {
  const { user, logout } = useAuth();
  const nav = useNavigate();
  const loc = useLocation();
  const { data: engs } = useLoad(() => api<Engagement[]>("/api/engagements"), [loc.pathname === "/"]);
  const { data: eng } = useLoad(() => (eid ? api<Engagement>(`/api/engagements/${eid}`) : Promise.resolve(null)), [eid, loc.pathname], 15000);
  const s = eng?.stats;
  const link = (to: string, label: string, count?: number) => (
    <NavLink to={`/e/${eid}${to}`} end={to === ""}>
      <span>{label}</span>
      {count !== undefined && <span className="count">{count}</span>}
    </NavLink>
  );
  return (
    <aside className="side">
      <div className="brand">
        <span className="brand-mark">
          <svg width="14" height="14" viewBox="0 0 32 32"><path d="M6 8h20M6 16h14M6 24h9" stroke="#e8b04a" strokeWidth="4" strokeLinecap="round" /></svg>
        </span>
        Fieldnotes
      </div>
      <div className="eng-switch">
        <select value={eid ?? ""} onChange={(e) => nav(e.target.value ? `/e/${e.target.value}` : "/")}>
          <option value="">All engagements…</option>
          {engs?.map((e) => <option key={e.id} value={e.id}>{e.name}</option>)}
        </select>
      </div>
      {eid ? (
        <nav className="nav">
          {link("", "Overview")}
          {link("/computers", "Computers", s?.computers)}
          {link("/timeline", "Timeline", s?.events)}
          {link("/commands", "Terminal commands", s?.commands)}
          {link("/ingest", "Ingest", s?.pending ? s.pending : s?.sources)}
          {link("/teamservers", "Team servers", s?.teamservers)}
          {link("/settings", "Settings")}
        </nav>
      ) : (
        <nav className="nav"><NavLink to="/" end>Engagements</NavLink></nav>
      )}
      <div className="side-foot">
        <span className="who">Signed in as <b style={{ color: "var(--text)" }}>{user?.username}</b>{user?.is_admin && " (admin)"}</span>
        <span className="row" style={{ gap: 4 }}>
          <NavLink to="/admin" className="btn ghost sm">Account</NavLink>
          <button className="btn ghost sm" onClick={logout}>Log out</button>
        </span>
      </div>
    </aside>
  );
}
