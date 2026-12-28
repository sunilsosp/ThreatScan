# ThreatScan

ThreatScan is an early-stage, offline-first cybersecurity learning tool for reviewing files, URL strings and messages against local threat signatures and heuristic rules. It is designed for student labs and authorized local analysis, not production incident response. No external scanning service or API key is required at runtime; installing dependencies may require internet access.

| Part | Tech | Job |
|---|---|---|
| `engine/` | Python (standard library only) | Detection rules: file patterns, entropy, URL and SMS checks |
| `server/` | Node.js, Express, Mongoose | API, file hashing (SHA-256, MD5), database access |
| `client/` | React (Vite) | Web interface |
| Database | MongoDB | `scans` (history) and `signatures` (known bad hashes) |

## Run it (three terminals)

Install Node.js 18+, Python 3.9+ and MongoDB Community Server, and make sure `mongod` is running.

```bash
# 1. Python engine
python engine/scanner.py

# 2. API server
cd server && npm install && npm run seed && npm start

# 3. Web app
cd client && npm install && npm run dev      # open http://localhost:5173
```

Test it: save the text `X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*` into a file and scan it. It is the harmless standard antivirus test file, so you should get "Likely malicious".

## How a scan works
1. The browser sends the file, URL or text to the Node API.
2. For files, Node computes SHA-256 and MD5 and looks them up in the `signatures` collection. A known hash match sets the final score to 100.
3. Node sends the content to the Python engine, which returns a score (0-100) and the rules that matched. 35 or more is suspicious, 70 or more is malicious.
4. Node saves the result in `scans` and returns it to the page.

## Managing the database
Use `cd server` then `node manage.js <command>`:

| Command | What it does |
|---|---|
| `seed` | Create indexes and add the EICAR test signature |
| `stats` / `list` | Show scan counts or list signatures |
| `add "<name>" <hash>` / `remove <hash>` | Add or delete a signature |
| `export sigs.json` / `import sigs.json` | Back up or share signatures |
| `purge-scans 30` | Delete scans older than 30 days |

You can also manage signatures from the Signatures tab. Other tips:
- Set `SCAN_TTL_DAYS=90` before starting the server to make MongoDB delete old scans automatically. If you change it later, drop the `createdAt_1` index on `scans` first.
- Full backup: `mongodump --db threatscan --out backup/`. Restore: `mongorestore backup/`.
- Browse the data with MongoDB Compass at `mongodb://127.0.0.1:27017`.
- Environment variables: `MONGO_URL`, `ENGINE_URL`.

## Running engine regression tests

From the repository root, with Python 3.9 or later:

```bash
python -m unittest discover -s tests -v
```

Tests use harmless synthetic input and cover file signatures, entropy, URL and message heuristics, verdict thresholds and score caps. These are engine unit tests only; they do not exercise MongoDB, the Node API or the React interface.

## Safety and privacy

- Run only in a trusted local lab. The current Node API has no authentication and permits cross-origin requests; do not expose it to the internet or other untrusted networks.
- URL checks inspect the string locally; they do not visit the supplied address.
- Scan history stores filenames and up to 300 characters of submitted URLs or message text. Use synthetic inputs, never passwords, private messages or personal data.
- Treat results as triage signals. A clean result does not establish safety; legitimate files and URLs may also trigger rules.

## Contributing

Reproduce bugs using synthetic inputs and include the relevant version, expected behavior and actual behavior. For code changes, include a focused regression test where practical and run the engine test command above. Review dependencies and changes before deployment.

## Project status

This is a student-maintained learning project. External adoption and production readiness have not been established. Future work includes stricter input validation, authenticated access, integration testing, dependency reviews and clearer detection limitations.

## License

Released under the [MIT License](LICENSE). Third-party dependencies retain their own licenses.
