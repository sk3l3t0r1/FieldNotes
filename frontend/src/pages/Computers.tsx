import { FormEvent, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, ComputerSummary, download, fmtTime } from "../api";
import { Loading, Modal, useDebounced, useLoad, useToast } from "../ui";

export default function Computers({ eid }: { eid: number }) {
  const [q, setQ] = useState("");
  const [onlyComp, setOnlyComp] = useState(false);
  const dq = useDebounced(q);
  const nav = useNavigate();
  const { data, error, reload } = useLoad(
    () => api<ComputerSummary[]>(`/api/engagements/${eid}/computers`, { params: { q: dq, compromised: onlyComp || undefined } }),
    [eid, dq, onlyComp]);
  const [adding, setAdding] = useState(false);
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Computers</h1>
          <div className="sub">Built automatically from terminal and Cobalt Strike output. Merged by hostname, MAC, then IP.</div>
        </div>
        <div className="row">
          <button className="btn" onClick={() => download(`/api/engagements/${eid}/export/computers`, { format: "csv" })}>Export CSV</button>
          <button className="btn" onClick={() => setAdding(true)}>Add manually</button>
        </div>
      </div>
      <div className="filters">
        <input className="search" placeholder="Search hostname, IP, MAC, OS…" value={q} onChange={(e) => setQ(e.target.value)} />
        <label className="check"><input type="checkbox" checked={onlyComp} onChange={(e) => setOnlyComp(e.target.checked)} /> Access obtained only</label>
        <span className="grow" />
        <span className="muted mono" style={{ fontSize: 12 }}>{data?.length ?? 0} hosts</span>
      </div>
      {!data ? <Loading error={error} /> : data.length === 0 ? <div className="panel empty">No computers match.</div> : (
        <div className="panel table-wrap">
          <table>
            <thead>
              <tr><th>Hostname</th><th>IP addresses</th><th>MAC</th><th>Operating system</th><th>Domain</th>
                <th style={{ textAlign: "right" }}>Ports</th><th style={{ textAlign: "right" }}>Software</th><th style={{ textAlign: "right" }}>Events</th><th>Last seen (UTC)</th></tr>
            </thead>
            <tbody>
              {data.map((c) => (
                <tr key={c.id} className="clickable" onClick={() => nav(`/e/${eid}/computers/${c.id}`)}>
                  <td>
                    <div className="row" style={{ gap: 6 }}>
                      <b>{c.hostname || <span className="dim">unknown</span>}</b>
                      {c.compromised && <span className="badge red">access</span>}
                      {!!c.beacons && <span className="badge amber">{c.beacons} beacon{c.beacons > 1 ? "s" : ""}</span>}
                    </div>
                    {c.fqdn && <div className="muted mono" style={{ fontSize: 11.5 }}>{c.fqdn}</div>}
                  </td>
                  <td className="mono">{c.ips.join(", ") || "—"}</td>
                  <td className="mono muted">{c.macs[0] || "—"}</td>
                  <td>{c.os_name || <span className="dim">—</span>}{c.os_version && <span className="muted mono" style={{ fontSize: 11.5 }}> {c.os_version}</span>}</td>
                  <td className="muted">{c.domain || "—"}</td>
                  <td className="num">{c.ports || ""}</td>
                  <td className="num">{c.software || ""}</td>
                  <td className="num">{c.events || ""}</td>
                  <td className="mono muted">{fmtTime(c.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {adding && <AddComputer eid={eid} onClose={() => { setAdding(false); reload(); }} />}
    </div>
  );
}

function AddComputer({ eid, onClose }: { eid: number; onClose: () => void }) {
  const toast = useToast();
  const [f, setF] = useState({ hostname: "", ip: "", os_name: "", notes: "" });
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await api(`/api/engagements/${eid}/computers`, { body: { hostname: f.hostname || null, ip: f.ip || null, os_name: f.os_name || null, notes: f.notes || null } });
      onClose();
    } catch (ex) { toast((ex as Error).message, true); }
  };
  return (
    <Modal title="Add computer" onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        <div className="row">
          <label className="field grow">Hostname<input value={f.hostname} onChange={(e) => setF({ ...f, hostname: e.target.value })} /></label>
          <label className="field grow">IP<input value={f.ip} onChange={(e) => setF({ ...f, ip: e.target.value })} /></label>
        </div>
        <label className="field">OS<input value={f.os_name} onChange={(e) => setF({ ...f, os_name: e.target.value })} /></label>
        <label className="field">Notes<textarea rows={3} value={f.notes} onChange={(e) => setF({ ...f, notes: e.target.value })} /></label>
        <div className="row"><span className="grow" /><button className="btn primary" disabled={!f.hostname && !f.ip}>Add</button></div>
      </form>
    </Modal>
  );
}
