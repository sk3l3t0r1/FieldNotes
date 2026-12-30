import { Link } from "react-router-dom";
import { api, ComputerSummary, Engagement, fmtTime, TEvent } from "../api";
import { Loading, useLoad } from "../ui";

export default function Overview({ eid }: { eid: number }) {
  const { data: eng, error } = useLoad(() => api<Engagement>(`/api/engagements/${eid}`), [eid], 15000);
  const { data: comps } = useLoad(() => api<ComputerSummary[]>(`/api/engagements/${eid}/computers`, { params: { compromised: true } }), [eid]);
  const { data: recent } = useLoad(
    () => api<{ items: TEvent[] }>(`/api/engagements/${eid}/timeline`, { params: { limit: 12, order: "desc", type: ["command", "session", "initial_access", "indicator"] } }),
    [eid], 15000);
  if (!eng) return <div className="page"><Loading error={error} /></div>;
  const s = eng.stats || {};
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{eng.name}</h1>
          <div className="sub">{eng.client || "No client set"} · {eng.kind === "redteam" ? "Red team" : "Penetration test"}{eng.start_date ? ` · ${fmtTime(eng.start_date).slice(0, 10)} → ${eng.end_date ? fmtTime(eng.end_date).slice(0, 10) : "…"}` : ""}</div>
        </div>
        <div className="row">
          <Link className="btn" to={`/e/${eid}/ingest`}>Upload logs</Link>
          <Link className="btn primary" to={`/e/${eid}/timeline`}>Open timeline</Link>
        </div>
      </div>
      <div className="tiles">
        <div className="tile"><div className="v">{s.computers ?? 0}</div><div className="k">Computers</div></div>
        <div className="tile hot"><div className="v">{s.compromised ?? 0}</div><div className="k">With access obtained</div></div>
        <div className="tile"><div className="v">{s.beacons ?? 0}</div><div className="k">Beacon / SSH sessions</div></div>
        <div className="tile"><div className="v">{s.events ?? 0}</div><div className="k">Timeline events</div></div>
        <div className="tile"><div className="v">{s.commands ?? 0}</div><div className="k">Terminal commands</div></div>
        <div className="tile"><div className="v">{s.sources ?? 0}</div><div className="k">Log files{s.pending ? ` · ${s.pending} queued` : ""}</div></div>
      </div>
      <div className="grid2">
        <div className="panel">
          <div className="panel-head"><h3>Access obtained</h3><Link to={`/e/${eid}/computers`} className="btn ghost sm">All computers</Link></div>
          {!comps ? <Loading /> : comps.length === 0 ? <div className="empty">Nothing yet.</div> : (
            <table>
              <thead><tr><th>Host</th><th>IP</th><th>OS</th><th>Last seen</th></tr></thead>
              <tbody>
                {comps.slice(0, 15).map((c) => (
                  <tr key={c.id}>
                    <td><Link to={`/e/${eid}/computers/${c.id}`}>{c.hostname || c.ips[0] || `#${c.id}`}</Link></td>
                    <td className="mono">{c.ips[0] || "—"}</td>
                    <td className="muted">{c.os_name || "—"}</td>
                    <td className="mono muted">{fmtTime(c.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        <div className="panel">
          <div className="panel-head"><h3>Recent activity (UTC)</h3></div>
          {!recent ? <Loading /> : recent.items.length === 0 ? <div className="empty">No events yet.</div> : (
            <table>
              <tbody>
                {recent.items.map((e) => (
                  <tr key={e.id}>
                    <td className="mono muted" style={{ whiteSpace: "nowrap" }}>{fmtTime(e.ts)}</td>
                    <td className="muted">{e.operator || ""}</td>
                    <td>{e.hostname || ""}</td>
                    <td className="mono" style={{ wordBreak: "break-all" }}>{e.command || e.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}
