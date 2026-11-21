import express from "express";
import cors from "cors";
import crypto from "crypto";
import { connect, Scan, Signature } from "./models.js";

const ENGINE = process.env.ENGINE_URL || "http://127.0.0.1:5001/scan";
const app = express();
app.use(cors());
app.use(express.json({ limit: "15mb" }));
const wrap = (fn) => (req, res) => fn(req, res).catch((e) => res.status(500).json({ error: e.message }));
const hash = (algo, buf) => crypto.createHash(algo).update(buf).digest("hex");

app.post("/api/scan", wrap(async (req, res) => {
  const { kind, content, filename } = req.body;
  if (!["file", "url", "text"].includes(kind) || !content)
    return res.status(400).json({ error: "kind (file, url or text) and content are required" });

  let extra = {}, known = null;
  if (kind === "file") {
    const buf = Buffer.from(content, "base64");
    extra = { sha256: hash("sha256", buf), md5: hash("md5", buf), size: buf.length };
    known = await Signature.findOne({ $or: [{ sha256: extra.sha256 }, { md5: extra.md5 }] });
  }

  let r;
  try {
    const e = await fetch(ENGINE, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ kind, content }) });
    r = await e.json();
    if (!e.ok) throw new Error(r.error);
  } catch (err) {
    return res.status(502).json({ error: "Python engine is not reachable: " + err.message });
  }

  let { score, verdict, findings } = r;
  if (known) {
    findings = [{ rule: `Matches known bad hash: ${known.name}`, points: 100 }, ...findings];
    score = 100; verdict = "malicious";
  }
  const doc = await Scan.create({
    kind, target: kind === "file" ? filename || "unnamed file" : content.slice(0, 300),
    ...extra, score, verdict, findings, knownSignature: known?.name,
  });
  res.json(doc);
}));

app.get("/api/scans", wrap(async (_req, res) => res.json(await Scan.find().sort({ createdAt: -1 }).limit(50))));

app.get("/api/stats", wrap(async (_req, res) => {
  const rows = await Scan.aggregate([{ $group: { _id: "$verdict", n: { $sum: 1 } } }]);
  const by = Object.fromEntries(rows.map((r) => [r._id, r.n]));
  res.json({ clean: by.clean || 0, suspicious: by.suspicious || 0, malicious: by.malicious || 0, signatures: await Signature.countDocuments() });
}));

app.get("/api/signatures", wrap(async (_req, res) => res.json(await Signature.find().sort({ addedAt: -1 }))));
app.post("/api/signatures", wrap(async (req, res) => {
  try { res.status(201).json(await Signature.create(req.body)); }
  catch (e) { res.status(400).json({ error: e.code === 11000 ? "That hash is already in the database" : "Enter a name and a valid SHA-256 (64 hex) or MD5 (32 hex) hash" }); }
}));
app.delete("/api/signatures/:id", wrap(async (req, res) => { await Signature.findByIdAndDelete(req.params.id); res.json({ ok: true }); }));

connect().then(() => app.listen(4000, () => console.log("API on http://localhost:4000")))
  .catch((e) => { console.error("MongoDB connection failed:", e.message); process.exit(1); });
