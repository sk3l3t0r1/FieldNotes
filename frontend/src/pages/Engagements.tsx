import { FormEvent, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, Engagement, fmtTime } from "../api";
import { Loading, Modal, useLoad, useToast } from "../ui";

export default function Engagements() {
  const { data, error } = useLoad(() => api<Engagement[]>("/api/engagements"), []);
  const [open, setOpen] = useState(false);
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Engagements</h1>
          <div className="sub">Each engagement keeps its own computers, timeline, logs and team servers.</div>
        </div>
        <button className="btn primary" onClick={() => setOpen(true)}>New engagement</button>
      </div>
      {!data ? <Loading error={error} /> : data.length === 0 ? (
        <div className="panel empty">No engagements yet. Create one to start ingesting logs.</div>
      ) : (
        <div className="panel table-wrap">
          <table>
            <thead><tr><th>Name</th><th>Client</th><th>Type</th><th>Window</th><th style={{ textAlign: "right" }}>Computers</th><th style={{ textAlign: "right" }}>Events</th><th>Slug (drop folder)</th></tr></thead>
            <tbody>
              {data.map((e) => (
                <tr key={e.id}>
                  <td><Link to={`/e/${e.id}`}>{e.name}</Link></td>
                  <td>{e.client || <span className="dim">—</span>}</td>
                  <td><span className={"badge " + (e.kind === "redteam" ? "red" : "blue")}>{e.kind === "redteam" ? "red team" : "pentest"}</span></td>
                  <td className="mono muted">{e.start_date ? fmtTime(e.start_date).slice(0, 10) : "—"} → {e.end_date ? fmtTime(e.end_date).slice(0, 10) : "—"}</td>
                  <td className="num">{e.computers}</td>
                  <td className="num">{e.events}</td>
                  <td className="mono muted">{e.slug}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {open && <NewEngagement onClose={() => setOpen(false)} />}
    </div>
  );
}

function NewEngagement({ onClose }: { onClose: () => void }) {
  const nav = useNavigate();
  const toast = useToast();
  const [f, setF] = useState({ name: "", client: "", kind: "pentest", start_date: "", end_date: "", operator_hosts: "" });
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      const r = await api<Engagement>("/api/engagements", {
        body: {
          name: f.name, client: f.client || null, kind: f.kind,
          start_date: f.start_date ? new Date(f.start_date).toISOString() : null,
          end_date: f.end_date ? new Date(f.end_date).toISOString() : null,
          operator_hosts: f.operator_hosts.split(/[\s,]+/).filter(Boolean),
        },
      });
      nav(`/e/${r.id}`);
    } catch (ex) {
      toast((ex as Error).message, true);
    }
  };
  return (
    <Modal title="New engagement" onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        <label className="field">Name<input autoFocus value={f.name} onChange={set("name")} placeholder="ACME external + internal Q1" /></label>
        <div className="row">
          <label className="field grow">Client<input value={f.client} onChange={set("client")} /></label>
          <label className="field">Type<select value={f.kind} onChange={set("kind")}><option value="pentest">Penetration test</option><option value="redteam">Red team</option></select></label>
        </div>
        <div className="row">
          <label className="field grow">Start<input type="date" value={f.start_date} onChange={set("start_date")} /></label>
          <label className="field grow">End<input type="date" value={f.end_date} onChange={set("end_date")} /></label>
        </div>
        <label className="field">Operator hosts (excluded from computer objects)
          <input value={f.operator_hosts} onChange={set("operator_hosts")} placeholder="kali, jumpbox01, 10.10.99.5" />
        </label>
        <div className="row"><span className="grow" /><button type="button" className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!f.name}>Create</button></div>
      </form>
    </Modal>
  );
}
