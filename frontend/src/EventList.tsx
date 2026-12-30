import { Fragment, useState } from "react";
import { Link } from "react-router-dom";
import { api, fmtDay, fmtTime, TEvent } from "./api";
import { Output, useToast } from "./ui";

const LABEL: Record<string, string> = {
  command: "command", session: "new session", initial_access: "initial access", indicator: "IOC",
  operator_joined: "joined", operator_quit: "left", chat: "chat", task: "task", note: "note", output: "output", error: "error",
};

export function EventList({ eid, events, onChange, showHost = true }: {
  eid: number; events: TEvent[]; onChange?: (e: TEvent) => void; showHost?: boolean;
}) {
  let lastDay = "";
  return (
    <div className="tl">
      {events.map((e) => {
        const day = e.ts.slice(0, 10);
        const header = day !== lastDay;
        lastDay = day;
        return (
          <Fragment key={e.id}>
            {header && <div className="tl-day">{fmtDay(e.ts)} · UTC</div>}
            <EventRow eid={eid} e={e} onChange={onChange} showHost={showHost} />
          </Fragment>
        );
      })}
    </div>
  );
}

function EventRow({ eid, e, onChange, showHost }: { eid: number; e: TEvent; onChange?: (e: TEvent) => void; showHost: boolean }) {
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState(false);
  const [note, setNote] = useState(e.analyst_note || "");
  const toast = useToast();
  const patch = async (body: Partial<TEvent>) => {
    try {
      const r = await api<TEvent>(`/api/timeline/${e.id}`, { method: "PATCH", body });
      onChange?.(r);
    } catch (ex) { toast((ex as Error).message, true); }
  };
  const dotClass = e.source === "terminal" ? "terminal" : e.event_type;
  const outLines = e.output ? e.output.split("\n").length : 0;
  return (
    <div className={"ev" + (e.flagged ? " flagged" : "")}>
      <div className="t" title={e.ts}>{fmtTime(e.ts, false)}{e.ts_precision === "estimated" && <span title="Estimated time (no timestamp in prompt or timing file)">~</span>}</div>
      <div><div className={"dot " + dotClass} /></div>
      <div style={{ minWidth: 0 }}>
        <div className="ev-head">
          {e.command ? <span className="ev-cmd">{e.command}</span> : <span>{e.message}</span>}
          <span className="ev-actions">
            {e.output && <button className="btn ghost sm" onClick={() => setOpen(!open)}>{open ? "hide" : `output · ${outLines}`}</button>}
            <button className="btn ghost sm" onClick={() => setEditing(!editing)}>note</button>
            <button className={"star" + (e.flagged ? " on" : "")} title="Include in report" onClick={() => patch({ flagged: !e.flagged })}>★</button>
          </span>
        </div>
        {e.command && e.message && <div className="ev-msg">{e.message}</div>}
        <div className="ev-meta">
          <span className={"badge " + (e.event_type === "session" || e.event_type === "initial_access" ? "red" : e.event_type === "indicator" ? "amber" : "")}>{LABEL[e.event_type] || e.event_type}</span>
          <span className="badge">{e.source === "cobaltstrike" ? "CS" : e.source}</span>
          {e.operator && <span><b>{e.operator}</b></span>}
          {showHost && (e.hostname || e.ip) && (
            <span>on {e.computer_id ? <Link to={`/e/${eid}/computers/${e.computer_id}`}>{e.hostname || e.ip}</Link> : (e.hostname || e.ip)}</span>
          )}
          {e.user && <span>as {e.user}</span>}
          {e.process && <span className="mono">{e.process}{e.pid ? `:${e.pid}` : ""}</span>}
          {e.beacon_id && <span className="mono">beacon {e.beacon_id}</span>}
          {e.mitre.map((m) => <span key={m} className="mitre">{m}</span>)}
        </div>
        {e.analyst_note && !editing && <div className="note">{e.analyst_note}</div>}
        {editing && (
          <div className="row" style={{ marginTop: 6 }}>
            <input className="grow" autoFocus value={note} placeholder="Analyst note (shown in exports)" onChange={(ev) => setNote(ev.target.value)}
              onKeyDown={(ev) => { if (ev.key === "Enter") { patch({ analyst_note: note || null }); setEditing(false); } }} />
            <button className="btn sm primary" onClick={() => { patch({ analyst_note: note || null }); setEditing(false); }}>Save</button>
          </div>
        )}
        {open && e.output && <Output text={e.output} />}
      </div>
    </div>
  );
}
