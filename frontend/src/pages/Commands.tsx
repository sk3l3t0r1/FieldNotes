import { useState } from "react";
import { Link } from "react-router-dom";
import { api, Cmd, fmtTime } from "../api";
import { Loading, Output, useDebounced, useLoad } from "../ui";

export default function Commands({ eid }: { eid: number }) {
  const [q, setQ] = useState("");
  const [remoteOnly, setRemoteOnly] = useState(false);
  const dq = useDebounced(q);
  const { data, error } = useLoad(
    () => api<{ total: number; items: Cmd[] }>(`/api/engagements/${eid}/commands`, { params: { q: dq, limit: 2000 } }), [eid, dq]);
  const [open, setOpen] = useState<Record<number, string | null>>({});
  const toggle = async (c: Cmd) => {
    if (c.id in open) { const n = { ...open }; delete n[c.id]; setOpen(n); return; }
    const full = await api<Cmd>(`/api/commands/${c.id}`);
    setOpen({ ...open, [c.id]: full.output });
  };
  const items = (data?.items || []).filter((c) => !remoteOnly || c.target || c.computer_id);
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Terminal commands</h1>
          <div className="sub">Commands from uploaded <code>script</code> logs and terminal command CSVs. Search covers command text and any captured output.</div>
        </div>
      </div>
      <div className="filters">
        <input className="search grow" placeholder="Search commands and output (e.g. password, Pwn3d, 10.10.20.15)…" value={q} onChange={(e) => setQ(e.target.value)} />
        <label className="check"><input type="checkbox" checked={remoteOnly} onChange={(e) => setRemoteOnly(e.target.checked)} /> Remote shells only</label>
        <span className="muted mono" style={{ fontSize: 12 }}>{data?.total ?? 0} commands</span>
      </div>
      {!data ? <Loading error={error} /> : items.length === 0 ? <div className="panel empty">No commands.</div> : (
        <div className="panel table-wrap">
          <table>
            <thead><tr><th>Time (UTC)</th><th>Operator</th><th>Where</th><th>Command</th><th style={{ textAlign: "right" }}>Lines</th></tr></thead>
            <tbody>
              {items.map((c) => (
                <tr key={c.id} className="clickable" onClick={() => toggle(c)}>
                  <td className="mono muted" style={{ whiteSpace: "nowrap" }}>{fmtTime(c.ts)}{c.ts_precision === "estimated" && <span title="estimated">~</span>}</td>
                  <td className="muted">{c.operator}</td>
                  <td style={{ whiteSpace: "nowrap" }}>
                    {c.computer_id ? <Link to={`/e/${eid}/computers/${c.computer_id}`} onClick={(e) => e.stopPropagation()}>{c.target || c.shell_host}</Link>
                      : <span className="muted">{c.target || c.shell_host || "local"}</span>}
                    <div className="dim" style={{ fontSize: 11 }}>{c.shell_user ? `${c.shell_user} · ` : ""}{c.prompt_kind}</div>
                  </td>
                  <td style={{ minWidth: 0, width: "100%" }}>
                    <span className="mono">{c.command}</span>
                    {open[c.id] !== undefined && open[c.id] && <Output text={open[c.id] as string} />}
                  </td>
                  <td className="num">{c.output_lines || ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
