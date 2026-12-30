import { useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api, Cmd, ComputerDetail, ComputerSummary, fmtTime, Observation, Proc, TEvent } from "../api";
import { EventList } from "../EventList";
import { Loading, Modal, Output, useLoad, useToast } from "../ui";

type Tab = "overview" | "processes" | "software" | "ports" | "timeline" | "commands" | "evidence";

export default function ComputerPage({ eid }: { eid: number }) {
  const cid = Number(useParams().cid);
  const { data: c, error, reload, setData } = useLoad(() => api<ComputerDetail>(`/api/computers/${cid}`), [cid]);
  const [tab, setTab] = useState<Tab>("overview");
  const [merging, setMerging] = useState(false);
  const nav = useNavigate();
  const toast = useToast();
  if (!c) return <div className="page"><Loading error={error} /></div>;

  const save = async (body: Partial<ComputerDetail>) => {
    try { setData(await api<ComputerDetail>(`/api/computers/${cid}`, { method: "PATCH", body })); toast("Saved"); }
    catch (ex) { toast((ex as Error).message, true); }
  };
  const del = async () => {
    if (!confirm(`Delete ${c.hostname || "this computer"}? Timeline events and commands are kept but unlinked.`)) return;
    await api(`/api/computers/${cid}`, { method: "DELETE" });
    nav(`/e/${eid}/computers`);
  };
  const tabs: [Tab, string, number?][] = [
    ["overview", "Overview"], ["processes", "Processes", c.processes.length], ["software", "Software", c.software.length],
    ["ports", "Ports", c.ports.length], ["timeline", "Timeline"], ["commands", "Commands"], ["evidence", "Evidence"],
  ];
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="muted" style={{ fontSize: 12 }}><Link to={`/e/${eid}/computers`}>Computers</Link> /</div>
          <div className="row" style={{ marginTop: 4 }}>
            <h1>{c.hostname || c.ips[0] || `Computer #${c.id}`}</h1>
            {c.compromised && <span className="badge red">access obtained</span>}
            {c.tags.map((t) => <span key={t} className="tag">{t}</span>)}
          </div>
          <div className="sub mono">{[c.fqdn, c.ips.join(", "), c.os_name].filter(Boolean).join("  ·  ")}</div>
        </div>
        <div className="row">
          <button className="btn" onClick={() => save({ compromised: !c.compromised })}>{c.compromised ? "Clear access flag" : "Mark access obtained"}</button>
          <button className="btn" onClick={() => setMerging(true)}>Merge…</button>
          <button className="btn danger" onClick={del}>Delete</button>
        </div>
      </div>
      <div className="tabs">
        {tabs.map(([k, label, n]) => (
          <button key={k} className={tab === k ? "on" : ""} onClick={() => setTab(k)}>{label}{n !== undefined && <span className="count">{n}</span>}</button>
        ))}
      </div>
      {tab === "overview" && <OverviewTab c={c} save={save} />}
      {tab === "processes" && <ProcessesTab c={c} />}
      {tab === "software" && <SoftwareTab c={c} />}
      {tab === "ports" && <PortsTab c={c} />}
      {tab === "timeline" && <HostTimeline eid={eid} cid={cid} />}
      {tab === "commands" && <HostCommands cid={cid} />}
      {tab === "evidence" && <Evidence cid={cid} />}
      {merging && <MergeModal eid={eid} c={c} onClose={() => { setMerging(false); reload(); }} />}
    </div>
  );
}

function OverviewTab({ c, save }: { c: ComputerDetail; save: (b: Partial<ComputerDetail>) => void }) {
  const [notes, setNotes] = useState(c.notes || "");
  const [tags, setTags] = useState(c.tags.join(", "));
  const [edit, setEdit] = useState(false);
  const [f, setF] = useState({ hostname: c.hostname || "", fqdn: c.fqdn || "", domain: c.domain || "", os_name: c.os_name || "", os_version: c.os_version || "" });
  const extra = Object.entries(c.extra || {});
  return (
    <div className="grid2">
      <div className="stack">
        <div className="panel">
          <div className="panel-head"><h3>Identity</h3><button className="btn ghost sm" onClick={() => setEdit(!edit)}>{edit ? "Cancel" : "Edit"}</button></div>
          <div className="panel-body">
            {edit ? (
              <div className="stack">
                {(Object.keys(f) as (keyof typeof f)[]).map((k) => (
                  <label key={k} className="field">{k.replace("_", " ")}<input value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} /></label>
                ))}
                <div className="muted" style={{ fontSize: 12 }}>Manual edits take priority over parsed values.</div>
                <div className="row"><span className="grow" /><button className="btn primary" onClick={() => { save(f); setEdit(false); }}>Save</button></div>
              </div>
            ) : (
              <dl className="kv">
                <dt>Hostname</dt><dd>{c.hostname || "—"}</dd>
                <dt>FQDN</dt><dd>{c.fqdn || "—"}</dd>
                <dt>Domain</dt><dd>{c.domain || "—"}</dd>
                <dt>OS</dt><dd>{c.os_name || "—"}</dd>
                <dt>Version / build</dt><dd>{[c.os_version, c.os_build && `build ${c.os_build}`].filter(Boolean).join(" · ") || "—"}</dd>
                <dt>Architecture</dt><dd>{c.arch || "—"}</dd>
                {c.kernel && <><dt>Kernel</dt><dd>{c.kernel}</dd></>}
                <dt>First seen</dt><dd>{fmtTime(c.first_seen)}</dd>
                <dt>Last seen</dt><dd>{fmtTime(c.last_seen)}</dd>
              </dl>
            )}
          </div>
        </div>
        <div className="panel">
          <div className="panel-head"><h3>Network interfaces</h3></div>
          {c.addresses.length === 0 ? <div className="empty">None recorded.</div> : (
            <table>
              <thead><tr><th>IP</th><th>MAC</th><th>Interface</th><th>Mask</th><th>Gateway</th><th>DNS</th></tr></thead>
              <tbody>
                {c.addresses.map((a) => (
                  <tr key={a.id}>
                    <td className="mono">{a.ip || "—"}</td><td className="mono">{a.mac || "—"}</td>
                    <td className="muted">{a.interface || "—"}</td><td className="mono muted">{a.netmask || ""}</td>
                    <td className="mono muted">{a.gateway || ""}</td><td className="mono muted">{a.dns_servers.join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        {c.beacons.length > 0 && (
          <div className="panel">
            <div className="panel-head"><h3>Cobalt Strike sessions</h3></div>
            <table>
              <thead><tr><th>ID</th><th>User</th><th>Process</th><th>Arch</th><th>External IP</th><th>First / last seen</th></tr></thead>
              <tbody>
                {c.beacons.map((b) => (
                  <tr key={b.beacon_id}>
                    <td className="mono">{b.beacon_id}<div className="muted" style={{ fontSize: 11 }}>{b.session_type}</div></td>
                    <td>{b.user}</td><td className="mono">{b.process}{b.pid ? `:${b.pid}` : ""}</td><td>{b.arch}</td>
                    <td className="mono muted">{b.external_ip || "—"}</td>
                    <td className="mono muted">{fmtTime(b.first_seen)}<br />{fmtTime(b.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <div className="stack">
        <div className="panel">
          <div className="panel-head"><h3>Notes & tags</h3></div>
          <div className="panel-body stack">
            <textarea rows={8} value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Findings, creds used, cleanup items…" />
            <label className="field">Tags (comma separated)<input value={tags} onChange={(e) => setTags(e.target.value)} placeholder="dc, high-value, cleanup-needed" /></label>
            <div className="row"><span className="grow" /><button className="btn primary" onClick={() => save({ notes, tags: tags.split(",").map((t) => t.trim()).filter(Boolean) })}>Save</button></div>
          </div>
        </div>
        {extra.length > 0 && (
          <div className="panel">
            <div className="panel-head"><h3>Additional attributes</h3></div>
            <div className="panel-body">
              <dl className="kv">
                {extra.map(([k, v]) => (
                  <Fragmentish key={k} k={k} v={v} />
                ))}
              </dl>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function Fragmentish({ k, v }: { k: string; v: unknown }) {
  return (<><dt>{k.replace(/_/g, " ")}</dt><dd>{Array.isArray(v) ? v.join(", ") : String(v)}</dd></>);
}

function ProcessesTab({ c }: { c: ComputerDetail }) {
  const [snapId, setSnapId] = useState<number | null>(c.process_snapshots[0]?.id ?? null);
  const [q, setQ] = useState("");
  const [tree, setTree] = useState(false);
  const { data } = useLoad(
    () => (snapId && snapId !== c.process_snapshots[0]?.id
      ? api<{ processes: Proc[] }>(`/api/computers/${c.id}/processes/${snapId}`).then((r) => r.processes)
      : Promise.resolve(c.processes)),
    [snapId, c.id]);
  const procs = data || [];
  const rows = useMemo(() => {
    const ql = q.toLowerCase();
    const flat = procs.filter((p) => !ql || [p.name, p.user, p.cmdline, String(p.pid)].some((x) => x?.toLowerCase().includes(ql)));
    if (!tree || ql) return flat.map((p) => ({ p, depth: 0 }));
    const byParent = new Map<number | undefined, Proc[]>();
    const pids = new Set(procs.map((p) => p.pid));
    procs.forEach((p) => {
      const key = p.ppid !== undefined && pids.has(p.ppid) && p.ppid !== p.pid ? p.ppid : undefined;
      byParent.set(key, [...(byParent.get(key) || []), p]);
    });
    const out: { p: Proc; depth: number }[] = [];
    const walk = (key: number | undefined, depth: number) => (byParent.get(key) || []).forEach((p) => { out.push({ p, depth }); if (p.pid !== undefined && depth < 30) walk(p.pid, depth + 1); });
    walk(undefined, 0);
    return out;
  }, [procs, q, tree]);
  if (c.process_snapshots.length === 0) return <div className="panel empty">No process listings yet. Run <code>ps</code> (Cobalt Strike), <code>tasklist</code>, <code>Get-Process</code> or <code>ps aux</code> on this host.</div>;
  const hasPpid = procs.some((p) => p.ppid !== undefined);
  return (
    <div className="stack">
      <div className="filters">
        <select value={snapId ?? ""} onChange={(e) => setSnapId(Number(e.target.value))}>
          {c.process_snapshots.map((s, i) => <option key={s.id} value={s.id}>{fmtTime(s.captured_at)} · {s.method} · {s.count} procs{i === 0 ? " (latest)" : ""}</option>)}
        </select>
        <input className="search" placeholder="Filter by name, user, PID…" value={q} onChange={(e) => setQ(e.target.value)} />
        {hasPpid && <label className="check"><input type="checkbox" checked={tree} onChange={(e) => setTree(e.target.checked)} /> Tree view</label>}
      </div>
      <div className="panel table-wrap">
        <table>
          <thead><tr><th style={{ textAlign: "right" }}>PID</th><th style={{ textAlign: "right" }}>PPID</th><th>Name</th><th>User</th><th>Arch</th><th>Session</th><th>Command line / services</th></tr></thead>
          <tbody>
            {rows.map(({ p, depth }, i) => (
              <tr key={`${p.pid}-${i}`}>
                <td className="num">{p.pid}</td><td className="num">{p.ppid ?? ""}</td>
                <td className="mono" style={{ paddingLeft: 10 + depth * 14 }}>{p.name}</td>
                <td className="muted">{p.user || ""}</td><td className="muted">{p.arch || ""}</td><td className="muted">{p.session || ""}</td>
                <td className="mono muted" style={{ maxWidth: 520, wordBreak: "break-all" }}>{p.cmdline || ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function SoftwareTab({ c }: { c: ComputerDetail }) {
  const [q, setQ] = useState("");
  const rows = c.software.filter((s) => !q || `${s.name} ${s.vendor} ${s.version}`.toLowerCase().includes(q.toLowerCase()));
  if (c.software.length === 0) return <div className="panel empty">No software inventory yet. Supported: registry Uninstall keys (reg query / PowerShell), wmic product, Win32_Product, dpkg -l, rpm -qa, apt list --installed.</div>;
  return (
    <div className="stack">
      <div className="filters"><input className="search" placeholder="Filter software…" value={q} onChange={(e) => setQ(e.target.value)} /></div>
      <div className="panel table-wrap">
        <table>
          <thead><tr><th>Name</th><th>Version</th><th>Vendor</th><th>Source</th><th>Last seen</th></tr></thead>
          <tbody>{rows.map((s) => (
            <tr key={s.id}><td>{s.name}</td><td className="mono">{s.version || "—"}</td><td className="muted">{s.vendor || ""}</td><td className="muted">{s.method}</td><td className="mono muted">{fmtTime(s.last_seen)}</td></tr>
          ))}</tbody>
        </table>
      </div>
    </div>
  );
}

function PortsTab({ c }: { c: ComputerDetail }) {
  if (c.ports.length === 0) return <div className="panel empty">No open ports recorded (nmap, nxc and Cobalt Strike portscan output are parsed).</div>;
  return (
    <div className="panel table-wrap">
      <table>
        <thead><tr><th style={{ textAlign: "right" }}>Port</th><th>Proto</th><th>State</th><th>Service</th><th>Version / banner</th><th>Last seen</th></tr></thead>
        <tbody>{c.ports.map((p) => (
          <tr key={`${p.port}/${p.proto}`}><td className="num">{p.port}</td><td className="muted">{p.proto}</td><td>{p.state}</td><td className="mono">{p.service || ""}</td><td className="muted">{p.version || ""}</td><td className="mono muted">{fmtTime(p.last_seen)}</td></tr>
        ))}</tbody>
      </table>
    </div>
  );
}

function HostTimeline({ eid, cid }: { eid: number; cid: number }) {
  const { data, setData } = useLoad(() => api<TEvent[]>(`/api/computers/${cid}/timeline`), [cid]);
  if (!data) return <Loading />;
  if (!data.length) return <div className="panel empty">No timeline events linked to this host.</div>;
  return <EventList eid={eid} events={data} showHost={false} onChange={(ne) => setData(data.map((x) => (x.id === ne.id ? ne : x)))} />;
}

function HostCommands({ cid }: { cid: number }) {
  const { data } = useLoad(() => api<Cmd[]>(`/api/computers/${cid}/commands`), [cid]);
  const [open, setOpen] = useState<number | null>(null);
  if (!data) return <Loading />;
  if (!data.length) return <div className="panel empty">No terminal commands were run on this host.</div>;
  return (
    <div className="panel table-wrap">
      <table>
        <thead><tr><th>Time (UTC)</th><th>Operator</th><th>Shell</th><th>Command</th></tr></thead>
        <tbody>{data.map((c) => (
          <tr key={c.id} className="clickable" onClick={() => setOpen(open === c.id ? null : c.id)}>
            <td className="mono muted" style={{ whiteSpace: "nowrap" }}>{fmtTime(c.ts)}{c.ts_precision === "estimated" ? "~" : ""}</td>
            <td className="muted">{c.operator}</td><td className="muted">{c.prompt_kind}</td>
            <td><span className="mono">{c.command}</span>{open === c.id && c.output && <Output text={c.output} />}</td>
          </tr>
        ))}</tbody>
      </table>
    </div>
  );
}

function Evidence({ cid }: { cid: number }) {
  const { data } = useLoad(() => api<Observation[]>(`/api/computers/${cid}/observations`), [cid]);
  if (!data) return <Loading />;
  return (
    <div className="panel table-wrap">
      <div className="panel-head"><span className="muted" style={{ fontSize: 12.5 }}>Every fact on this computer and the log line it came from.</span></div>
      <table>
        <thead><tr><th>Observed (UTC)</th><th>Parser</th><th>Summary</th><th>Command</th><th>Source</th></tr></thead>
        <tbody>{data.map((o) => (
          <tr key={o.id}>
            <td className="mono muted" style={{ whiteSpace: "nowrap" }}>{fmtTime(o.observed_at)}</td>
            <td><span className="badge">{o.kind}</span></td>
            <td>{o.summary}</td>
            <td className="mono muted" style={{ maxWidth: 360, wordBreak: "break-all" }}>{o.command}</td>
            <td className="mono muted">{o.source_filename}{o.line_no ? `:${o.line_no}` : ""}</td>
          </tr>
        ))}</tbody>
      </table>
    </div>
  );
}

function MergeModal({ eid, c, onClose }: { eid: number; c: ComputerDetail; onClose: () => void }) {
  const { data } = useLoad(() => api<ComputerSummary[]>(`/api/engagements/${eid}/computers`), [eid]);
  const [other, setOther] = useState<number | null>(null);
  const toast = useToast();
  const go = async () => {
    try { await api(`/api/computers/${c.id}/merge`, { body: { other_id: other } }); toast("Merged"); onClose(); }
    catch (ex) { toast((ex as Error).message, true); }
  };
  return (
    <Modal title={`Merge into ${c.hostname || c.ips[0]}`} onClose={onClose}>
      <div className="stack">
        <div className="muted" style={{ fontSize: 13 }}>The selected computer is folded into this one: addresses, ports, software, processes, events and evidence move over, then it is deleted.</div>
        <select value={other ?? ""} onChange={(e) => setOther(Number(e.target.value) || null)}>
          <option value="">Choose a computer…</option>
          {data?.filter((x) => x.id !== c.id).map((x) => <option key={x.id} value={x.id}>{x.hostname || "(no hostname)"} — {x.ips.join(", ")}</option>)}
        </select>
        <div className="row"><span className="grow" /><button className="btn primary" disabled={!other} onClick={go}>Merge</button></div>
      </div>
    </Modal>
  );
}
