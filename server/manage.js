// Database management CLI. Usage: node manage.js <command>
import fs from "fs";
import mongoose from "mongoose";
import { connect, Scan, Signature } from "./models.js";

const [cmd, a, b] = process.argv.slice(2);
const EICAR = { name: "EICAR test file", sha256: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", md5: "44d88612fea8a8f36de82e1278abb02f" };
const help = `Commands:
  seed                    create indexes and add the EICAR test signature
  stats                   count scans by verdict and signatures
  list                    list signatures
  add <name> <hash>       add a signature (SHA-256 or MD5)
  remove <hash>           delete a signature
  export <file.json>      save all signatures to a file
  import <file.json>      load signatures from a file (skips duplicates)
  purge-scans [days]      delete scans older than N days (default: all)`;

await connect();
await Promise.all([Scan.syncIndexes(), Signature.syncIndexes()]);
const byHash = (h) => (h.length === 64 ? { sha256: h.toLowerCase() } : { md5: h.toLowerCase() });

if (cmd === "seed") { await Signature.updateOne({ sha256: EICAR.sha256 }, EICAR, { upsert: true }); console.log("Seeded."); }
else if (cmd === "stats") {
  console.log(await Scan.aggregate([{ $group: { _id: "$verdict", n: { $sum: 1 } } }]));
  console.log("signatures:", await Signature.countDocuments());
} else if (cmd === "list") (await Signature.find()).forEach((s) => console.log(s.name, s.sha256 || s.md5));
else if (cmd === "add" && a && b) { await Signature.create({ name: a, ...byHash(b) }); console.log("Added."); }
else if (cmd === "remove" && a) console.log("Removed:", (await Signature.deleteOne(byHash(a))).deletedCount);
else if (cmd === "export" && a) { fs.writeFileSync(a, JSON.stringify(await Signature.find({}, "-_id -__v").lean(), null, 2)); console.log("Exported to", a); }
else if (cmd === "import" && a) {
  let n = 0;
  for (const s of JSON.parse(fs.readFileSync(a, "utf8"))) { try { await Signature.create(s); n++; } catch {} }
  console.log("Imported", n);
} else if (cmd === "purge-scans") {
  const cutoff = a ? new Date(Date.now() - Number(a) * 86400000) : new Date();
  console.log("Deleted:", (await Scan.deleteMany({ createdAt: { $lt: cutoff } })).deletedCount);
} else console.log(help);
await mongoose.disconnect();
