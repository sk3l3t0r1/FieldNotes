import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, Engagement } from "../api";
import { Loading, useAuth, useLoad, useToast } from "../ui";

export default function Settings({ eid }: { eid: number }) {
  const { data: eng, error } = useLoad(() => api<Engagement>(`/api/engagements/${eid}`), [eid]);
  const [f, setF] = useState({ name: "", client: "", kind: "pentest", start_date: "", end_date: "", notes: "", operator_hosts: "" });
  const toast = useToast();
  const { user } = useAuth();
  const nav = useNavigate();
  useEffect(() => {
    if (eng) setF({
      name: eng.name, client: eng.client || "", kind: eng.kind, notes: eng.notes || "",
      start_date: eng.start_date?.slice(0, 10) || "", end_date: eng.end_date?.slice(0, 10) || "", operator_hosts: eng.operator_hosts.join(", "),
    });
  }, [eng]);
  if (!eng) return <div className="page"><Loading error={error} /></div>;
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const save = async () => {
    try {
      await api(`/api/engagements/${eid}`, {
        method: "PATCH",
        body: { ...f, client: f.client || null, notes: f.notes || null,
          start_date: f.start_date ? new Date(f.start_date).toISOString() : null, end_date: f.end_date ? new Date(f.end_date).toISOString() : null,
          operator_hosts: f.operator_hosts.split(/[\s,]+/).filter(Boolean) },
      });
      toast("Saved");
    } catch (ex) { toast((ex as Error).message, true); }
  };
  const del = async () => {
    const s = prompt(`This permanently deletes the engagement and all parsed data. Type the slug "${eng.slug}" to confirm.`);
    if (s !== eng.slug) return;
    try { await api(`/api/engagements/${eid}`, { method: "DELETE", params: { confirm: s } }); nav("/"); }
    catch (ex) { toast((ex as Error).message, true); }
  };
  return (
    <div className="page" style={{ maxWidth: 760 }}>
      <div className="page-head"><h1>Engagement settings</h1></div>
      <div className="panel"><div className="panel-body stack">
        <label className="field">Name<input value={f.name} onChange={set("name")} /></label>
        <div className="row">
          <label className="field grow">Client<input value={f.client} onChange={set("client")} /></label>
          <label className="field">Type<select value={f.kind} onChange={set("kind")}><option value="pentest">Penetration test</option><option value="redteam">Red team</option></select></label>
        </div>
        <div className="row">
          <label className="field grow">Start<input type="date" value={f.start_date} onChange={set("start_date")} /></label>
          <label className="field grow">End<input type="date" value={f.end_date} onChange={set("end_date")} /></label>
        </div>
        <label className="field">Operator hosts — hostnames/IPs of tester machines and jump boxes; never turned into computer objects
          <input value={f.operator_hosts} onChange={set("operator_hosts")} placeholder="kali, attack01, 10.10.99.5" />
        </label>
        <label className="field">Notes<textarea rows={5} value={f.notes} onChange={set("notes")} /></label>
        <div className="row"><span className="muted mono" style={{ fontSize: 12 }}>slug: {eng.slug}</span><span className="grow" /><button className="btn primary" onClick={save}>Save</button></div>
      </div></div>
      {user?.is_admin && (
        <div className="panel" style={{ marginTop: 16, borderColor: "rgba(229,83,75,.4)" }}>
          <div className="panel-body row"><div className="grow"><b>Delete engagement</b><div className="muted" style={{ fontSize: 12.5 }}>Removes every computer, event, command and ingested file record.</div></div>
            <button className="btn danger" onClick={del}>Delete…</button></div>
        </div>
      )}
    </div>
  );
}
