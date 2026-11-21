import { useEffect, useState } from "react";

const api = async (path, opts) => {
  const r = await fetch("/api" + path, opts && { ...opts, headers: { "Content-Type": "application/json" } });
  const data = await r.json();
  if (!r.ok) throw new Error(data.error || "Request failed");
  return data;
};
const toBase64 = (file) => new Promise((ok, fail) => {
  const fr = new FileReader();
  fr.onload = () => ok(fr.result.split(",")[1]);
  fr.onerror = () => fail(new Error("Could not read the file"));
  fr.readAsDataURL(file);
});

function Meter({ score, verdict }) {
  return (
    <div className="meter" aria-label={`Risk score ${score} of 100`}>
      <div className={"fill " + verdict} style={{ width: score + "%" }} />
      <span className="tick" style={{ left: "35%" }} /><span className="tick" style={{ left: "70%" }} />
      <div className="scale"><span>Clean</span><span style={{ left: "35%" }}>Suspicious</span><span style={{ left: "70%" }}>Malicious</span></div>
    </div>
  );
}

function Result({ r }) {
  return (
    <section className="panel result">
      <h2 className={r.verdict}>{r.verdict === "clean" ? "No threats found" : r.verdict === "suspicious" ? "Looks suspicious" : "Likely malicious"}</h2>
      <p className="muted">Risk score {r.score} of 100 for {r.kind === "file" ? r.target : "this " + r.kind}</p>
      <Meter score={r.score} verdict={r.verdict} />
      {r.sha256 && <dl><dt>SHA-256</dt><dd>{r.sha256}</dd><dt>MD5</dt><dd>{r.md5}</dd><dt>Size</dt><dd>{r.size} bytes</dd></dl>}
      <h3>What the scan found</h3>
      {r.findings.length ? <ul>{r.findings.map((f, i) => <li key={i}><b>+{f.points}</b> {f.rule}</li>)}</ul>
        : <p className="muted">No rules matched. This does not prove the item is safe, only that nothing known was detected.</p>}
    </section>
  );
}

function ScanTab({ onDone }) {
  const [kind, setKind] = useState("file");
  const [text, setText] = useState("");
  const [file, setFile] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [res, setRes] = useState(null);

  const submit = async (e) => {
    e.preventDefault(); setErr(""); setBusy(true);
    try {
      const content = kind === "file" ? await toBase64(file) : text;
      const body = JSON.stringify({ kind, content, filename: file?.name });
      setRes(await api("/scan", { method: "POST", body })); onDone();
    } catch (x) { setErr(x.message); }
    setBusy(false);
  };
  const ready = kind === "file" ? file : text.trim();

  return (
    <>
      <form className="panel" onSubmit={submit}>
        <div className="seg" role="tablist">
          {[['file', 'File'], ['url', 'URL'], ['text', 'Message text']].map(([k, l]) =>
            <button type="button" key={k} className={kind === k ? "on" : ""} onClick={() => { setKind(k); setRes(null); setErr(""); }}>{l}</button>)}
        </div>
        {kind === "file" && <label className="drop"><input type="file" onChange={(e) => setFile(e.target.files[0])} />{file ? file.name : "Choose a file to scan (up to 10 MB)"}</label>}
        {kind === "url" && <input className="field" placeholder="https://example.com/login" value={text} onChange={(e) => setText(e.target.value)} />}
        {kind === "text" && <textarea className="field" rows="5" placeholder="Paste an SMS or email text" value={text} onChange={(e) => setText(e.target.value)} />}
        <button className="primary" disabled={!ready || busy}>{busy ? "Scanning" : "Scan " + (kind === "text" ? "message" : kind)}</button>
        {err && <p className="error" role="alert">{err}</p>}
      </form>
      {res && <Result r={res} />}
    </>
  );
}

function History({ rows }) {
  if (!rows.length) return <p className="panel muted">No scans yet. Run a scan and it will appear here.</p>;
  return (
    <div className="panel scroll"><table>
      <thead><tr><th>Result</th><th>Item</th><th>Score</th><th>When</th></tr></thead>
      <tbody>{rows.map((s) => <tr key={s._id}>
        <td><span className={"pill " + s.verdict}>{s.verdict}</span></td>
        <td className="clip">{s.kind}: {s.target}</td><td>{s.score}</td><td>{new Date(s.createdAt).toLocaleString()}</td>
      </tr>)}</tbody>
    </table></div>
  );
}

function Signatures({ onChange }) {
  const [list, setList] = useState([]);
  const [name, setName] = useState("");
  const [hash, setHash] = useState("");
  const [err, setErr] = useState("");
  const load = () => api("/signatures").then(setList);
  useEffect(() => { load(); }, []);
  const add = async (e) => {
    e.preventDefault(); setErr("");
    const h = hash.trim();
    try { await api("/signatures", { method: "POST", body: JSON.stringify({ name, [h.length === 32 ? "md5" : "sha256"]: h }) }); setName(""); setHash(""); load(); onChange(); }
    catch (x) { setErr(x.message); }
  };
  const del = async (id) => { await api("/signatures/" + id, { method: "DELETE" }); load(); onChange(); };
  return (
    <>
      <form className="panel row" onSubmit={add}>
        <input className="field" placeholder="Threat name" value={name} onChange={(e) => setName(e.target.value)} />
        <input className="field" placeholder="SHA-256 or MD5 hash" value={hash} onChange={(e) => setHash(e.target.value)} />
        <button className="primary" disabled={!name || !hash}>Add signature</button>
        {err && <p className="error" role="alert">{err}</p>}
      </form>
      <div className="panel scroll"><table>
        <thead><tr><th>Name</th><th>Hash</th><th></th></tr></thead>
        <tbody>{list.map((s) => <tr key={s._id}><td>{s.name}</td><td className="clip mono">{s.sha256 || s.md5}</td>
          <td><button className="link" onClick={() => del(s._id)}>Delete</button></td></tr>)}</tbody>
      </table>{!list.length && <p className="muted">The database is empty. Run npm run seed in the server folder or add a signature above.</p>}</div>
    </>
  );
}

export default function App() {
  const [tab, setTab] = useState("scan");
  const [stats, setStats] = useState(null);
  const [rows, setRows] = useState([]);
  const refresh = () => { api("/stats").then(setStats).catch(() => {}); api("/scans").then(setRows).catch(() => {}); };
  useEffect(refresh, []);
  return (
    <main>
      <header>
        <h1>ThreatScan</h1>
        <p className="muted">Check files, links and messages against your own local threat database. Works without internet.</p>
        {stats && <p className="stats">{stats.malicious} malicious, {stats.suspicious} suspicious, {stats.clean} clean, {stats.signatures} known signatures</p>}
        <nav>{[['scan', 'Scan'], ['history', 'History'], ['sigs', 'Signatures']].map(([k, l]) =>
          <button key={k} className={tab === k ? "on" : ""} onClick={() => setTab(k)}>{l}</button>)}</nav>
      </header>
      {tab === "scan" && <ScanTab onDone={refresh} />}
      {tab === "history" && <History rows={rows} />}
      {tab === "sigs" && <Signatures onChange={refresh} />}
    </main>
  );
}
