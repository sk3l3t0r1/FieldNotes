import { DragEvent, useRef, useState } from "react";
import { api, download, Engagement, fmtBytes, fmtTime, Source } from "../api";
import { CopyBlock, Loading, useAuth, useLoad, useToast } from "../ui";

export default function Ingest({ eid }: { eid: number }) {
  const { user } = useAuth();
  const toast = useToast();
  const { data: eng } = useLoad(() => api<Engagement>(`/api/engagements/${eid}`), [eid]);
  const { data: sources, reload } = useLoad(() => api<Source[]>(`/api/engagements/${eid}/sources`), [eid], 4000);
  const [over, setOver] = useState(false);
  const [busy, setBusy] = useState(false);
  const [kind, setKind] = useState("auto");
  const [operator, setOperator] = useState("");
  const [apiKey, setApiKey] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);

  const send = async (files: FileList | File[]) => {
    const arr = Array.from(files);
    if (!arr.length) return;
    const form = new FormData();
    arr.forEach((f) => form.append("files", f, f.name));
    form.append("kind", kind);
    if (operator) form.append("operator", operator);
    setBusy(true);
    try {
      const r = await api<Source[]>(`/api/engagements/${eid}/upload`, { form });
      const dup = r.filter((x) => x.duplicate).length;
      toast(`Queued ${r.length - dup} file(s)${dup ? `, ${dup} already ingested` : ""}`);
      reload();
    } catch (ex) { toast((ex as Error).message, true); }
    finally { setBusy(false); if (input.current) input.current.value = ""; }
  };
  const onDrop = (e: DragEvent) => { e.preventDefault(); setOver(false); send(e.dataTransfer.files); };
  const act = async (s: Source, what: "reprocess" | "delete") => {
    if (what === "delete" && !confirm(`Delete ${s.filename} and everything parsed from it?`)) return;
    try {
      await api(`/api/sources/${s.id}${what === "reprocess" ? "/reprocess" : ""}`, { method: what === "delete" ? "DELETE" : "POST" });
      reload();
    } catch (ex) { toast((ex as Error).message, true); }
  };
  const newKey = async () => {
    if (user?.has_api_key && !confirm("This replaces your existing API key. Continue?")) return;
    const r = await api<{ api_key: string }>("/api/auth/api-key", { method: "POST" });
    setApiKey(r.api_key);
  };
  const origin = window.location.origin;
  return (
    <div className="page">
      <div className="page-head">
        <div><h1>Ingest</h1><div className="sub">Drop end-of-day terminal logs here, or Cobalt Strike logs if a team server can't be reached over SSH.</div></div>
      </div>
      <div className="grid2" style={{ marginBottom: 16 }}>
        <div className="panel">
          <div className="panel-head"><h3>Upload</h3></div>
          <div className="panel-body stack">
            <div className={"drop" + (over ? " over" : "")} onClick={() => input.current?.click()}
              onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={onDrop}>
              {busy ? "Uploading…" : <>Drop files here or click to choose<div className="dim" style={{ fontSize: 12, marginTop: 6 }}>
                Typescripts (+ matching <span className="mono">.timing</span> file), CS <span className="mono">beacon_*.log</span> / <span className="mono">events.log</span>, a .zip / .tar.gz of a CS logs folder, a terminal command CSV, or an activity / deconfliction log</div></>}
            </div>
            <input ref={input} type="file" multiple hidden onChange={(e) => e.target.files && send(e.target.files)} />
            <div className="row">
              <label className="field grow">File type<select value={kind} onChange={(e) => setKind(e.target.value)}>
                <option value="auto">Detect automatically</option><option value="terminal">Terminal (script) log</option>
                <option value="terminal_csv">Terminal commands (CSV/TSV)</option>
                <option value="cs_beacon">Cobalt Strike beacon log</option><option value="cs_events">Cobalt Strike events.log</option>
                <option value="activity_log">Activity / deconfliction log (CSV/TSV)</option>
              </select></label>
              <label className="field grow">Operator<input value={operator} placeholder={user?.username} onChange={(e) => setOperator(e.target.value)} /></label>
            </div>
          </div>
        </div>
        <div className="panel">
          <div className="panel-head"><h3>Other ways in</h3></div>
          <div className="panel-body stack" style={{ fontSize: 13 }}>
            <div>
              <b>Drop folder.</b> <span className="muted">Files copied here are picked up within ~20 s. A sub-folder name is used as the operator.</span>
              <CopyBlock text={`${eng?.inbox_path || "…"}/<operator>/`} />
            </div>
            <div>
              <b>curl / scripts.</b> <span className="muted">Uses a personal API key.</span>{" "}
              <button className="btn sm" onClick={newKey}>{user?.has_api_key ? "Rotate API key" : "Create API key"}</button>
              {apiKey && <div className="note" style={{ marginTop: 6 }}>Shown once: <span className="mono">{apiKey}</span></div>}
              <CopyBlock text={`curl -sk -H "X-API-Key: $FIELDNOTES_KEY" \\\n  -F files=@session.log -F files=@session.log.timing \\\n  ${origin}/api/engagements/${eid}/upload`} />
            </div>
          </div>
        </div>
      </div>
      <details className="panel" style={{ marginBottom: 16 }}>
        <summary className="panel-head" style={{ cursor: "pointer" }}><h3>Recommended tester shell setup</h3><span className="muted" style={{ fontSize: 12 }}>exact timestamps for every command</span></summary>
        <div className="panel-body stack" style={{ fontSize: 13 }}>
          <div className="muted">Add to <span className="mono">~/.zshrc</span> or <span className="mono">~/.bashrc</span>. The timing file gives each command an exact time; the timestamp in the prompt is a fallback.</div>
          <CopyBlock text={`# Log every interactive shell with timing data
if [ -z "$FIELDNOTES_LOGGING" ] && [ -t 1 ]; then
  export FIELDNOTES_LOGGING=1
  mkdir -p ~/fieldnotes-logs
  f=~/fieldnotes-logs/$(hostname)_$(date -u +%Y%m%dT%H%M%SZ)_$$.log
  exec script -q -f --log-timing "$f.timing" "$f"
fi

# Optional: timestamp in the prompt (zsh)
#   PROMPT='[%D{%Y-%m-%d %H:%M:%S}] '$PROMPT
# bash
#   PS1='[\\D{%Y-%m-%d %H:%M:%S}] '$PS1`} />
          <div className="muted">End of day: <span className="mono">cp ~/fieldnotes-logs/* {eng?.inbox_path || "<inbox>"}/{user?.username}/</span> or upload both the <span className="mono">.log</span> and <span className="mono">.log.timing</span> files here.</div>
        </div>
      </details>
      <div className="panel table-wrap">
        <div className="panel-head"><h3>Ingested files</h3><span className="muted" style={{ fontSize: 12 }}>refreshes automatically</span></div>
        {!sources ? <Loading /> : sources.length === 0 ? <div className="empty">Nothing ingested yet.</div> : (
          <table>
            <thead><tr><th>File</th><th>Type</th><th>Origin</th><th>Operator</th><th style={{ textAlign: "right" }}>Size</th><th>Status</th><th>Result</th><th>Added</th><th /></tr></thead>
            <tbody>
              {sources.map((s) => (
                <tr key={s.id}>
                  <td className="mono" style={{ wordBreak: "break-all" }}>{s.filename}{s.has_timing && <span className="badge green" style={{ marginLeft: 6 }}>timing</span>}</td>
                  <td className="muted">{s.kind.replace("cs_", "CS ")}</td>
                  <td className="muted">{s.origin}</td>
                  <td className="muted">{s.operator || ""}</td>
                  <td className="num">{fmtBytes(s.size)}</td>
                  <td><span className={"status " + s.status}>{s.status}</span>{s.error && <div style={{ color: "var(--red)", fontSize: 11.5, maxWidth: 280 }}>{s.error}</div>}</td>
                  <td className="muted" style={{ fontSize: 12 }}>{summary(s)}</td>
                  <td className="mono muted">{fmtTime(s.created_at)}</td>
                  <td style={{ whiteSpace: "nowrap" }}>
                    <button className="btn ghost sm" onClick={() => download(`/api/sources/${s.id}/raw`, undefined, s.filename)}>raw</button>
                    <button className="btn ghost sm" onClick={() => act(s, "reprocess")}>reparse</button>
                    {s.origin !== "teamserver" && <button className="btn ghost sm danger" onClick={() => act(s, "delete")}>delete</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

function summary(s: Source): string {
  const st = s.stats || {};
  const parts: string[] = [];
  if (st.commands !== undefined) parts.push(`${st.commands} cmds`);
  if (st.events !== undefined) parts.push(`${st.events} events`);
  if (st.observations !== undefined) parts.push(`${st.observations} facts`);
  if (st.computers_touched !== undefined) parts.push(`${st.computers_touched} hosts`);
  if (st.timing === false && s.kind === "terminal") parts.push("no timing");
  return parts.join(" · ");
}
