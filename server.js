require("dotenv").config();
const express = require("express");
const cors = require("cors");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");

const app = express();
const PORT = process.env.PORT || 3001;
const JWT_SECRET = process.env.JWT_SECRET || "filehub_secret_ganti_ini";
const UPLOAD_DIR = process.env.UPLOAD_DIR || path.join(__dirname, "uploads");

// ── Setup ────────────────────────────────────────────────────────────────────
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const db = new Database(path.join(__dirname, "filehub.db"));

// ── Database Schema ──────────────────────────────────────────────────────────
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT DEFAULT 'user',
    created_at TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY,
    original_name TEXT NOT NULL,
    stored_name TEXT NOT NULL,
    size INTEGER NOT NULL,
    mime_type TEXT,
    uploader_id TEXT NOT NULL,
    uploader_name TEXT NOT NULL,
    target TEXT DEFAULT 'ALL',
    downloads INTEGER DEFAULT 0,
    uploaded_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (uploader_id) REFERENCES users(id)
  );
`);

// Seed admin default jika belum ada
const adminExists = db.prepare("SELECT id FROM users WHERE username = 'admin'").get();
if (!adminExists) {
  const hashed = bcrypt.hashSync("admin123", 10);
  db.prepare("INSERT INTO users (id, username, password, role) VALUES (?, ?, ?, ?)").run("u_admin", "admin", hashed, "admin");
  console.log("✓ Admin default dibuat: admin / admin123");
}

// ── Middleware ───────────────────────────────────────────────────────────────
app.use(cors({ origin: "*", methods: ["GET","POST","DELETE"], allowedHeaders: ["Content-Type","Authorization"] }));
app.use(express.json());

// Multer — simpan file ke disk
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOAD_DIR),
  filename: (req, file, cb) => {
    const unique = Date.now() + "_" + Math.random().toString(36).slice(2);
    const ext = path.extname(file.originalname);
    cb(null, unique + ext);
  }
});
const upload = multer({ storage, limits: { fileSize: 100 * 1024 * 1024 } }); // 100MB

// Auth middleware
function auth(req, res, next) {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "Token tidak ada" });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Token tidak valid" });
  }
}

function adminOnly(req, res, next) {
  if (req.user.role !== "admin") return res.status(403).json({ error: "Hanya admin" });
  next();
}

// ── Auth Routes ──────────────────────────────────────────────────────────────
app.post("/api/login", (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: "Isi semua field" });

  const user = db.prepare("SELECT * FROM users WHERE username = ?").get(username);
  if (!user || !bcrypt.compareSync(password, user.password))
    return res.status(401).json({ error: "Username atau password salah" });

  const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: "7d" });
  res.json({ token, user: { id: user.id, username: user.username, role: user.role } });
});

// ── User Routes (Admin only) ─────────────────────────────────────────────────
app.get("/api/users", auth, adminOnly, (req, res) => {
  const users = db.prepare("SELECT id, username, role, created_at FROM users ORDER BY created_at DESC").all();
  res.json(users);
});

app.post("/api/users", auth, adminOnly, (req, res) => {
  const { username, password, role } = req.body;
  if (!username || !password) return res.status(400).json({ error: "Isi semua field" });

  const exists = db.prepare("SELECT id FROM users WHERE username = ?").get(username);
  if (exists) return res.status(400).json({ error: "Username sudah ada" });

  const hashed = bcrypt.hashSync(password, 10);
  const id = "u_" + Date.now();
  db.prepare("INSERT INTO users (id, username, password, role) VALUES (?, ?, ?, ?)").run(id, username, hashed, role || "user");
  res.json({ success: true, id });
});

app.delete("/api/users/:id", auth, adminOnly, (req, res) => {
  if (req.params.id === req.user.id) return res.status(400).json({ error: "Tidak bisa hapus akun sendiri" });
  db.prepare("DELETE FROM users WHERE id = ?").run(req.params.id);
  res.json({ success: true });
});

// ── File Routes ──────────────────────────────────────────────────────────────
app.post("/api/upload", auth, upload.single("file"), (req, res) => {
  if (!req.file) return res.status(400).json({ error: "Tidak ada file" });

  const { target } = req.body;
  const id = "f_" + Date.now();

  db.prepare(`
    INSERT INTO files (id, original_name, stored_name, size, mime_type, uploader_id, uploader_name, target)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(id, req.file.originalname, req.file.filename, req.file.size, req.file.mimetype, req.user.id, req.user.username, target || "ALL");

  res.json({ success: true, id, name: req.file.originalname });
});

app.get("/api/files", auth, (req, res) => {
  let files;
  if (req.user.role === "admin") {
    files = db.prepare("SELECT * FROM files ORDER BY uploaded_at DESC").all();
  } else {
    files = db.prepare("SELECT * FROM files WHERE uploader_id = ? OR target = 'ALL' OR target = ? ORDER BY uploaded_at DESC")
      .all(req.user.id, req.user.id);
  }
  res.json(files);
});

app.get("/api/files/:id/download", auth, (req, res) => {
  const file = db.prepare("SELECT * FROM files WHERE id = ?").get(req.params.id);
  if (!file) return res.status(404).json({ error: "File tidak ditemukan" });

  // Cek akses
  if (req.user.role !== "admin" && file.uploader_id !== req.user.id && file.target !== "ALL" && file.target !== req.user.id)
    return res.status(403).json({ error: "Tidak punya akses" });

  const filePath = path.join(UPLOAD_DIR, file.stored_name);
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: "File hilang dari server" });

  db.prepare("UPDATE files SET downloads = downloads + 1 WHERE id = ?").run(file.id);
  res.download(filePath, file.original_name);
});

app.delete("/api/files/:id", auth, (req, res) => {
  const file = db.prepare("SELECT * FROM files WHERE id = ?").get(req.params.id);
  if (!file) return res.status(404).json({ error: "File tidak ditemukan" });

  if (req.user.role !== "admin" && file.uploader_id !== req.user.id)
    return res.status(403).json({ error: "Tidak punya akses" });

  const filePath = path.join(UPLOAD_DIR, file.stored_name);
  if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
  db.prepare("DELETE FROM files WHERE id = ?").run(file.id);
  res.json({ success: true });
});

// Health check
app.get("/api/health", (req, res) => res.json({ status: "ok", time: new Date().toISOString() }));

app.listen(PORT, () => console.log(`✓ FileHub backend jalan di port ${PORT}`));
