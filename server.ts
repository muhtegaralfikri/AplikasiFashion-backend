// server.ts - Kode Lengkap & Final

// Impor library yang dibutuhkan
import express from 'express';
import type { Request, Response } from 'express'; // Impor 'tipe' untuk Request & Response
import sqlite3 from 'sqlite3';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import crypto from 'crypto';

// Definisikan 'interface' untuk memberitahu TypeScript bentuk objek User
interface User {
    id: number;
    nama: string;
    email: string;
    password: string;
    reset_token: string | null;
    reset_token_expires: number | null;
}

// Menambahkan properti 'user' ke tipe Request dari Express
declare global {
  namespace Express {
    interface Request {
      user?: any;
    }
  }
}

// Middleware untuk verifikasi token (si "petugas keamanan")
const authenticateToken = (req: Request, res: Response, next: Function) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; // Ambil token dari header 'Bearer TOKEN'

    if (token == null) {
        return res.sendStatus(401); // 401 Unauthorized - jika tidak ada token
    }

    jwt.verify(token, JWT_SECRET, (err: any, user: any) => {
        if (err) {
            return res.sendStatus(403); // 403 Forbidden - jika token tidak valid
        }
        req.user = user; // Simpan data user yang terverifikasi ke object request
        next(); // Lanjutkan ke endpoint tujuan
    });
};

// Inisialisasi aplikasi Express
const app = express();
const port = 3000;
const JWT_SECRET = 'ganti-dengan-secret-key-yang-sangat-aman-nanti'; 

// Middleware agar server bisa membaca data JSON dari request
app.use(express.json());

// Koneksi ke database SQLite dan pembuatan tabel 'users'
const db = new sqlite3.Database('./users.db', (err) => {
    if (err) {
        console.error("Error membuka database:", err.message);
    } else {
        console.log("Berhasil terhubung ke database SQLite.");
        db.run(`CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nama TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            reset_token TEXT,
            reset_token_expires INTEGER
        )`);
    }
});

app.get('/', (req: Request, res: Response) => {
    res.send('<h1>🚀 Selamat Datang di API Aplikasi Fashion!</h1>');
});
// === API ENDPOINTS UNTUK FITUR USER ===

// 1. Endpoint untuk SIGN UP (REGISTER)
app.post('/register', async (req: Request, res: Response) => {
    const { nama, email, password } = req.body;

    if (!nama || !email || !password) {
        return res.status(400).json({ error: "Nama, email, dan password wajib diisi." });
    }

    try {
        // Enkripsi password sebelum disimpan ke database
        const hashedPassword = await bcrypt.hash(password, 10);
        const sql = "INSERT INTO users (nama, email, password) VALUES (?, ?, ?)";
        
        db.run(sql, [nama, email, hashedPassword], function(err) {
            if (err) {
                if (err.message.includes('SQLITE_CONSTRAINT')) {
                    return res.status(400).json({ error: "Email sudah terdaftar." });
                }
                return res.status(500).json({ error: err.message });
            }
            res.status(201).json({ message: "User berhasil dibuat", userId: this.lastID });
        });
    } catch (error) {
        res.status(500).json({ error: "Terjadi kesalahan pada server." });
    }
});

// 2. Endpoint untuk LOG IN
app.post('/login', (req: Request, res: Response) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({ error: "Email dan password wajib diisi." });
    }

    const sql = "SELECT * FROM users WHERE email = ?";
    
    // Gunakan 'User' untuk memberitahu tipe data dari hasil query
    db.get(sql, [email], async (err, user: User) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!user) return res.status(400).json({ error: "Email atau password salah." });

        const isPasswordValid = await bcrypt.compare(password, user.password);
        if (!isPasswordValid) return res.status(400).json({ error: "Email atau password salah." });

        // Buat token JWT jika login berhasil
        const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '1h' });
        res.json({ message: "Login berhasil", token });
    });
});

// 3. Endpoint untuk FORGOT PASSWORD
app.post('/forgot-password', (req: Request, res: Response) => {
    const { email } = req.body;
    const sql = "SELECT * FROM users WHERE email = ?";

    db.get(sql, [email], (err, user: User) => {
        if (err || !user) {
            return res.json({ message: "Jika email terdaftar, instruksi reset akan dikirim." });
        }

        const token = crypto.randomBytes(20).toString('hex');
        const expires = Date.now() + 3600000; // Token berlaku 1 jam

        const updateSql = "UPDATE users SET reset_token = ?, reset_token_expires = ? WHERE email = ?";
        db.run(updateSql, [token, expires, email], () => {
            console.log(`\nTOKEN RESET PASSWORD UNTUK ${email}: ${token}\n`);
            res.json({ message: "Token reset password telah dibuat (cek console backend)." });
        });
    });
});

// 4. Endpoint untuk RESET PASSWORD
app.post('/reset-password', (req: Request, res: Response) => {
    const { token, newPassword } = req.body;
    const sql = "SELECT * FROM users WHERE reset_token = ? AND reset_token_expires > ?";

    db.get(sql, [token, Date.now()], async (err, user: User) => {
        if (err || !user) {
            return res.status(400).json({ error: "Token tidak valid atau kedaluwarsa." });
        }

        const hashedPassword = await bcrypt.hash(newPassword, 10);
        const updateSql = "UPDATE users SET password = ?, reset_token = NULL, reset_token_expires = NULL WHERE id = ?";
        
        db.run(updateSql, [hashedPassword, user.id], (updateErr) => {
             if (updateErr) return res.status(500).json({ error: "Gagal mereset password." });
             res.json({ message: "Password berhasil direset." });
        });
    });
});

// 5. Endpoint yang dilindungi (hanya bisa diakses dengan token)
app.get('/profile', authenticateToken, (req: Request, res: Response) => {
    // Karena sudah melewati authenticateToken, kita bisa akses req.user
    const userId = req.user.id;
    
    const sql = "SELECT id, nama, email FROM users WHERE id = ?";
    db.get(sql, [userId], (err, row) => {
        if (err) {
            return res.status(500).json({ error: err.message });
        }
        res.json({
            message: "success",
            user: row
        });
    });
});

// Menjalankan server
app.listen(port, () => {
    console.log(`🚀 Server backend berjalan di http://localhost:${port}`);
});