import mongoose from "mongoose";

export const connect = () =>
  mongoose.connect(process.env.MONGO_URL || "mongodb://127.0.0.1:27017/threatscan");

// scans: one document per scan (history). Optional auto-delete: SCAN_TTL_DAYS=90
const scanSchema = new mongoose.Schema({
  kind: { type: String, enum: ["file", "url", "text"], required: true },
  target: String, sha256: String, md5: String, size: Number,
  score: Number, verdict: String, knownSignature: String,
  findings: [{ rule: String, points: Number, _id: false }],
  createdAt: { type: Date, default: Date.now },
});
const ttl = Number(process.env.SCAN_TTL_DAYS || 0);
scanSchema.index({ createdAt: 1 }, ttl > 0 ? { expireAfterSeconds: ttl * 86400 } : {});
scanSchema.index({ sha256: 1 });

// signatures: known-bad file hashes (the local "threat database")
const sigSchema = new mongoose.Schema({
  name: { type: String, required: true },
  sha256: { type: String, lowercase: true, unique: true, sparse: true, match: /^[a-f0-9]{64}$/ },
  md5: { type: String, lowercase: true, unique: true, sparse: true, match: /^[a-f0-9]{32}$/ },
  addedAt: { type: Date, default: Date.now },
});

export const Scan = mongoose.model("Scan", scanSchema);
export const Signature = mongoose.model("Signature", sigSchema);
