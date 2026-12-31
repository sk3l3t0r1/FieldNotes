import { FormEvent, useEffect, useState } from "react";
import { api, ComputerSummary, download, TEvent } from "../api";
import { EventList } from "../EventList";
import { Loading, Modal, useDebounced, useLoad, useToast } from "../ui";

type Facets = { types: Record<string, number>; operators: Record<string, number>; first: string | null; last: string | null };
const PAGE = 300;
const DEFAULT_TYPES = ["command", "session", "initial_access", "indicator", "note", "task"];

export default function Timeline({ eid }: { eid: number }) {
  const [q, setQ] = useState("");
  const dq = useDebounced(q);
  const [types, setTypes] = useState<string[]>([]);
  const [ops, setOps] = useState<string[]>([]);
  const [source, setSource] = useState("");
  const [flagged, setFlagged] = useState(false);
  const [hideEst, setHideEst] = useState(false);
  const [order, setOrder] = useState<"asc" | "desc">("asc");
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [items, setItems] = useState<TEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [adding, setAdding] = useState(false);
  const toast = useToast();
  const { data: facets } = useLoad(() => api<Facets>(`/api/engagements/${eid}/timeline/facets`), [eid]);

  const [ready, setReady] = useState(false);
  useEffect(() => {
    if (facets && !ready) {
      setTypes(Object.keys(facets.types).filter((t) => DEFAULT_TYPES.includes(t)));
      setReady(true);
    }
  }, [facets, ready]);

  const params = {
    q: dq, type: types, operator: ops, source: source || undefined, flagged, hide_estimated: hideEst, order,
    start: start ? new Date(start + "Z").toISOString() : undefined, end: end ? new Date(end + "Z").toISOString() : undefined,
  };
  const key = JSON.stringify(params);
  const load = async (offset: number) => {
    setLoading(true);
    try {
      const r = await api<{ total: number; items: TEvent[] }>(`/api/engagements/${eid}/timeline`, { params: { ...params, limit: PAGE, offset } });
      setTotal(r.total);
      setItems((prev) => (offset ? [...prev, ...r.items] : r.items));
    } catch (ex) { toast((ex as Error).message, true); }
    finally { setLoading(false); }
  };
  useEffect(() => { if (ready) load(0); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [eid, key, ready]);

  const toggle = (arr: string[], set: (v: string[]) => void, v: string) => set(arr.includes(v) ? arr.filter((x) => x !== v) : [...arr, v]);
  const exp = (format: string) => download(`/api/engagements/${eid}/timeline/export`, { ...params, format, include_output: format === "json" }, `timeline.${format}`)
    .catch((e) => toast(e.message, true));

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Timeline</h1>
          <div className="sub">All times UTC. ★ marks events for the report; "Flagged only" + export gives you the report appendix.</div>
        </div>
        <div className="row">
          <button className="btn" onClick={() => setAdding(true)}>Add event</button>
          <button className="btn" onClick={() => exp("csv")}>CSV</button>
          <button className="btn" onClick={() => exp("md")}>Markdown</button>
          <button className="btn" onClick={() => exp("json")}>JSON</button>
        </div>
      </div>
      <div className="filters" style={{ flexDirection: "column", alignItems: "stretch" }}>
        <div className="row">
          <input className="search grow" placeholder="Search commands, output, hosts, users, notes…" value={q} onChange={(e) => setQ(e.target.value)} />
          <select value={source} onChange={(e) => setSource(e.target.value)}>
            <option value="">All sources</option><option value="cobaltstrike">Cobalt Strike</option><option value="terminal">Terminal</option><option value="manual">Manual</option>
          </select>
          <input type="datetime-local" value={start} onChange={(e) => setStart(e.target.value)} title="From (UTC)" />
          <input type="datetime-local" value={end} onChange={(e) => setEnd(e.target.value)} title="To (UTC)" />
          <label className="check"><input type="checkbox" checked={flagged} onChange={(e) => setFlagged(e.target.checked)} /> Flagged only</label>
          <label className="check"><input type="checkbox" checked={hideEst} onChange={(e) => setHideEst(e.target.checked)} /> Hide estimated times</label>
          <select value={order} onChange={(e) => setOrder(e.target.value as "asc" | "desc")} title="Sort order">
            <option value="asc">Oldest first</option>
            <option value="desc">Newest first</option>
          </select>
        </div>
        {facets && (
          <div className="row">
            <span className="muted" style={{ fontSize: 12, width: 64 }}>Types</span>
            <div className="chips">
              {Object.entries(facets.types).sort((a, b) => b[1] - a[1]).map(([t, n]) => (
                <button key={t} className={"chip" + (types.includes(t) ? " on" : "")} onClick={() => toggle(types, setTypes, t)}>{t.replace(/_/g, " ")}<span className="n">{n}</span></button>
              ))}
            </div>
          </div>
        )}
        {facets && Object.keys(facets.operators).length > 0 && (
          <div className="row">
            <span className="muted" style={{ fontSize: 12, width: 64 }}>Operators</span>
            <div className="chips">
              {Object.entries(facets.operators).map(([o, n]) => (
                <button key={o} className={"chip" + (ops.includes(o) ? " on" : "")} onClick={() => toggle(ops, setOps, o)}>{o}<span className="n">{n}</span></button>
              ))}
            </div>
          </div>
        )}
      </div>
      <div className="muted mono" style={{ fontSize: 12, marginBottom: 6 }}>{total} events</div>
      {!ready || (loading && items.length === 0) ? <Loading /> : items.length === 0 ? <div className="panel empty">No events match these filters.</div> : (
        <>
          <EventList eid={eid} events={items} onChange={(ne) => setItems(items.map((x) => (x.id === ne.id ? ne : x)))} />
          {items.length < total && <div className="row" style={{ justifyContent: "center", marginTop: 16 }}><button className="btn" disabled={loading} onClick={() => load(items.length)}>Load more ({total - items.length} left)</button></div>}
        </>
      )}
      {adding && <AddEvent eid={eid} onClose={(saved) => { setAdding(false); if (saved) load(0); }} />}
    </div>
  );
}

function AddEvent({ eid, onClose }: { eid: number; onClose: (saved: boolean) => void }) {
  const { data: comps } = useLoad(() => api<ComputerSummary[]>(`/api/engagements/${eid}/computers`), [eid]);
  const now = new Date().toISOString().slice(0, 16);
  const [f, setF] = useState({ ts: now, event_type: "note", computer_id: "", command: "", message: "", mitre: "" });
  const toast = useToast();
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await api(`/api/engagements/${eid}/timeline`, {
        body: { ts: new Date(f.ts + "Z").toISOString(), event_type: f.event_type, computer_id: f.computer_id ? Number(f.computer_id) : null,
          command: f.command || null, message: f.message || null, mitre: f.mitre.split(/[\s,]+/).filter(Boolean) },
      });
      onClose(true);
    } catch (ex) { toast((ex as Error).message, true); }
  };
  return (
    <Modal title="Add timeline event" onClose={() => onClose(false)}>
      <form className="stack" onSubmit={submit}>
        <div className="row">
          <label className="field grow">Time (UTC)<input type="datetime-local" value={f.ts} onChange={(e) => setF({ ...f, ts: e.target.value })} /></label>
          <label className="field">Type<select value={f.event_type} onChange={(e) => setF({ ...f, event_type: e.target.value })}>
            {["note", "command", "initial_access", "indicator", "detection", "cleanup"].map((t) => <option key={t}>{t}</option>)}
          </select></label>
        </div>
        <label className="field">Computer<select value={f.computer_id} onChange={(e) => setF({ ...f, computer_id: e.target.value })}>
          <option value="">—</option>{comps?.map((c) => <option key={c.id} value={c.id}>{c.hostname || c.ips[0]}</option>)}
        </select></label>
        <label className="field">Command (optional)<input value={f.command} onChange={(e) => setF({ ...f, command: e.target.value })} /></label>
        <label className="field">Description<textarea rows={3} value={f.message} onChange={(e) => setF({ ...f, message: e.target.value })} /></label>
        <label className="field">ATT&CK IDs<input value={f.mitre} onChange={(e) => setF({ ...f, mitre: e.target.value })} placeholder="T1566.001, T1204" /></label>
        <div className="row"><span className="grow" /><button className="btn primary">Add</button></div>
      </form>
    </Modal>
  );
}
