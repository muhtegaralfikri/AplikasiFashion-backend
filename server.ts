// server.ts - Kode Lengkap & Final (Tanpa Diringkas)

// Impor library yang dibutuhkan
import express from 'express';
import type { Request, Response } from 'express';
import sqlite3 from 'sqlite3';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import crypto from 'crypto';

// === INTERFACE UNTUK TIPE DATA ===
interface User {
    id: number;
    nama: string;
    email: string;
    password: string;
    reset_token: string | null;
    reset_token_expires: number | null;
}

declare global {
  namespace Express {
    interface Request {
      user?: any;
    }
  }
}

// === INISIALISASI APLIKASI & MIDDLEWARE ===
const JWT_SECRET = 'ganti-dengan-secret-key-yang-sangat-aman-nanti'; 

const authenticateToken = (req: Request, res: Response, next: Function) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (token == null) return res.sendStatus(401);

    jwt.verify(token, JWT_SECRET, (err: any, user: any) => {
        if (err) return res.sendStatus(403);
        req.user = user;
        next();
    });
};

const app = express();
const port = 3000;
app.use(express.json());

// === KONEKSI DATABASE DAN PEMBUATAN TABEL ===
const db = new sqlite3.Database('./fashion_app.db', (err) => {
    if (err) {
        console.error("Error membuka database:", err.message);
    } else {
        console.log("Berhasil terhubung ke database SQLite.");
        db.serialize(() => {
            db.run(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, nama TEXT NOT NULL, email TEXT NOT NULL UNIQUE, password TEXT NOT NULL, reset_token TEXT, reset_token_expires INTEGER)`);
            db.run(`CREATE TABLE IF NOT EXISTS categories (id INTEGER PRIMARY KEY AUTOINCREMENT, nama TEXT NOT NULL UNIQUE, gambar_url TEXT, parent_id INTEGER, FOREIGN KEY (parent_id) REFERENCES categories (id))`);
            db.run(`CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY AUTOINCREMENT, nama_produk TEXT NOT NULL, deskripsi TEXT, harga INTEGER NOT NULL, harga_diskon INTEGER, rating REAL DEFAULT 0, ukuran TEXT, gambar_url TEXT, kategori_id INTEGER, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (kategori_id) REFERENCES categories (id))`);
        });
    }
});

// === API ENDPOINTS ===

// -- Endpoint Halaman Sambutan --
app.get('/', (req: Request, res: Response) => {
    res.send('<h1>🚀 Selamat Datang di API Aplikasi Fashion!</h1>');
});

// --- ENDPOINTS UNTUK FITUR USER ---
app.post('/register', async (req: Request, res: Response) => {
    const { nama, email, password } = req.body;
    if (!nama || !email || !password) return res.status(400).json({ error: "Nama, email, dan password wajib diisi." });
    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        const sql = "INSERT INTO users (nama, email, password) VALUES (?, ?, ?)";
        db.run(sql, [nama, email, hashedPassword], function(err) {
            if (err) {
                if (err.message.includes('SQLITE_CONSTRAINT')) return res.status(400).json({ error: "Email sudah terdaftar." });
                return res.status(500).json({ error: err.message });
            }
            res.status(201).json({ message: "User berhasil dibuat", userId: this.lastID });
        });
    } catch (error) {
        res.status(500).json({ error: "Terjadi kesalahan pada server." });
    }
});

app.post('/login', (req: Request, res: Response) => {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: "Email dan password wajib diisi." });
    const sql = "SELECT * FROM users WHERE email = ?";
    db.get(sql, [email], async (err, user: User) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!user) return res.status(400).json({ error: "Email atau password salah." });
        const isPasswordValid = await bcrypt.compare(password, user.password);
        if (!isPasswordValid) return res.status(400).json({ error: "Email atau password salah." });
        const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '1h' });
        res.json({ message: "Login berhasil", token });
    });
});

app.post('/forgot-password', (req: Request, res: Response) => {
    const { email } = req.body;
    const sql = "SELECT * FROM users WHERE email = ?";
    db.get(sql, [email], (err, user: User) => {
        if (err || !user) return res.json({ message: "Jika email terdaftar, instruksi reset akan dikirim." });
        const token = crypto.randomBytes(20).toString('hex');
        const expires = Date.now() + 3600000;
        const updateSql = "UPDATE users SET reset_token = ?, reset_token_expires = ? WHERE email = ?";
        db.run(updateSql, [token, expires, email], () => {
            console.log(`\nTOKEN RESET PASSWORD UNTUK ${email}: ${token}\n`);
            res.json({ message: "Token reset password telah dibuat (cek console backend)." });
        });
    });
});

app.post('/reset-password', (req: Request, res: Response) => {
    const { token, newPassword } = req.body;
    const sql = "SELECT * FROM users WHERE reset_token = ? AND reset_token_expires > ?";
    db.get(sql, [token, Date.now()], async (err, user: User) => {
        if (err || !user) return res.status(400).json({ error: "Token tidak valid atau kedaluwarsa." });
        const hashedPassword = await bcrypt.hash(newPassword, 10);
        const updateSql = "UPDATE users SET password = ?, reset_token = NULL, reset_token_expires = NULL WHERE id = ?";
        db.run(updateSql, [hashedPassword, user.id], (updateErr) => {
             if (updateErr) return res.status(500).json({ error: "Gagal mereset password." });
             res.json({ message: "Password berhasil direset." });
        });
    });
});

app.get('/profile', authenticateToken, (req: Request, res: Response) => {
    const userId = req.user.id;
    const sql = "SELECT id, nama, email FROM users WHERE id = ?";
    db.get(sql, [userId], (err, row) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ message: "success", user: row });
    });
});

// --- ENDPOINTS UNTUK PRODUK & KATEGORI ---
app.get('/home', async (req: Request, res: Response) => {
    try {
        const getBanners = new Promise((resolve, reject) => { db.all("SELECT * FROM categories WHERE parent_id IS NULL LIMIT 3", [], (err, rows) => { if (err) reject(err); resolve(rows); }); });
        const getSaleProducts = new Promise((resolve, reject) => { db.all("SELECT * FROM products WHERE harga_diskon IS NOT NULL LIMIT 4", [], (err, rows) => { if (err) reject(err); resolve(rows); }); });
        const getNewProducts = new Promise((resolve, reject) => { db.all("SELECT * FROM products ORDER BY created_at DESC LIMIT 4", [], (err, rows) => { if (err) reject(err); resolve(rows); }); });
        const [banners, saleProducts, newProducts] = await Promise.all([ getBanners, getSaleProducts, getNewProducts ]);
        res.json({ banners, saleProducts, newProducts });
    } catch (error: any) {
        res.status(500).json({ error: error.message });
    }
});

app.post('/categories', (req: Request, res: Response) => {
    const { nama, gambar_url, parent_id } = req.body;
    if (!nama) return res.status(400).json({ error: "Nama kategori wajib diisi." });
    
    const sql = `INSERT INTO categories (nama, gambar_url, parent_id) VALUES (?, ?, ?)`;
    db.run(sql, [nama, gambar_url, parent_id || null], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.status(201).json({ message: "Kategori berhasil ditambahkan", categoryId: this.lastID });
    });
});

app.post('/products', (req: Request, res: Response) => {
    const { nama_produk, deskripsi, harga, harga_diskon, rating, ukuran, gambar_url, kategori_id } = req.body;
    const sql = `INSERT INTO products (nama_produk, deskripsi, harga, harga_diskon, rating, ukuran, gambar_url, kategori_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`;
    db.run(sql, [nama_produk, deskripsi, harga, harga_diskon, rating, ukuran, gambar_url, kategori_id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.status(201).json({ message: "Produk berhasil ditambahkan", productId: this.lastID });
    });
});

app.get('/shop/categories', async (req: Request, res: Response) => {
    try {
        const getParentCategories = new Promise<any[]>((resolve, reject) => { db.all("SELECT * FROM categories WHERE parent_id IS NULL", [], (err, rows) => { if (err) reject(err); resolve(rows); }); });
        const parents = await getParentCategories;
        const result = [];
        for (const parent of parents) {
            const getSubCategories = new Promise((resolve, reject) => { db.all("SELECT * FROM categories WHERE parent_id = ?", [parent.id], (err, rows) => { if (err) reject(err); resolve(rows); }); });
            const subcategories = await getSubCategories;
            result.push({ ...parent, subcategories: subcategories });
        }
        res.json({ data: result });
    } catch (error: any) {
        res.status(500).json({ error: error.message });
    }
});

app.get('/products', (req: Request, res: Response) => {
    const { kategori_id, parent_kategori_id } = req.query;
    let sql = "SELECT * FROM products";
    const params: any[] = [];
    if (kategori_id) {
        sql += " WHERE kategori_id = ?";
        params.push(kategori_id);
    } else if (parent_kategori_id) {
        sql += " WHERE kategori_id IN (SELECT id FROM categories WHERE parent_id = ?)";
        params.push(parent_kategori_id);
    }
    db.all(sql, params, (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ message: "success", data: rows });
    });
});

// === MENJALANKAN SERVER ===
app.listen(port, () => {
    console.log(`🚀 Server backend berjalan di http://localhost:${port}`);
});