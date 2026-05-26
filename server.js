require('dotenv').config();
const express = require('express');
const mysql = require('mysql2');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const path = require('path');

const app = express();
app.use(express.json());
app.use(express.static(__dirname));
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));

// إعداد multer لرفع الملفات
const storage = multer.memoryStorage();
const upload = multer({ 
    storage: storage,
    limits: { fileSize: 5 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        const allowedTypes = /jpeg|jpg|png|gif|webp/;
        const mimetype = allowedTypes.test(file.mimetype);
        if (mimetype) {
            cb(null, true);
        } else {
            cb(new Error('نوع المغير غير مدعوم'));
        }
    }
});

// اتصال قاعدة البيانات
const db = mysql.createPool({
    host: process.env.DB_HOST,
    port: process.env.DB_PORT,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME,
    waitForConnections: true,
    connectionLimit: 10,
    ssl: { rejectUnauthorized: false }
});

// التحقق من التوكن
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'غير مصرح' });
    jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: 'توكن غير صالح' });
        req.user = user;
        next();
    });
};

// ============ API العامة ============
app.get('/api/menu', (req, res) => {
    db.query('SELECT id, name, description, price, category, image_type FROM menu_items ORDER BY category, name', (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results);
    });
});

app.get('/api/image/:id', (req, res) => {
    db.query('SELECT image, image_type FROM menu_items WHERE id = ?', [req.params.id], (err, results) => {
        if (err || results.length === 0 || !results[0].image) {
            return res.status(404).send('صورة غير موجودة');
        }
        res.set('Content-Type', results[0].image_type);
        res.send(results[0].image);
    });
});

// ============ API الأدمن ============
app.post('/api/admin/login', (req, res) => {
    const { username, password } = req.body;
    db.query('SELECT * FROM admin_users WHERE username = ?', [username], async (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        if (results.length === 0) return res.status(401).json({ error: 'بيانات دخول خاطئة' });
        const valid = await bcrypt.compare(password, results[0].password_hash);
        if (!valid) return res.status(401).json({ error: 'بيانات دخول خاطئة' });
        const token = jwt.sign({ id: results[0].id, username }, process.env.JWT_SECRET, { expiresIn: '24h' });
        res.json({ token, username });
    });
});

app.get('/api/admin/stats', authenticateToken, (req, res) => {
    db.query('SELECT COUNT(*) as totalItems FROM menu_items', (err, countResult) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ totalItems: countResult[0].totalItems });
    });
});

app.get('/api/admin/menu', authenticateToken, (req, res) => {
    db.query('SELECT id, name, description, price, category, image_type FROM menu_items ORDER BY id', (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results);
    });
});

app.post('/api/admin/menu', authenticateToken, upload.single('image'), (req, res) => {
    const { name, description, price, category } = req.body;
    const image = req.file ? req.file.buffer : null;
    const image_type = req.file ? req.file.mimetype : null;
    db.query(
        'INSERT INTO menu_items (name, description, price, category, image, image_type) VALUES (?, ?, ?, ?, ?, ?)',
        [name, description, price, category, image, image_type],
        (err, result) => {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ id: result.insertId, message: 'تمت الإضافة بنجاح' });
        }
    );
});

app.put('/api/admin/menu/:id', authenticateToken, upload.single('image'), (req, res) => {
    const { name, description, price, category } = req.body;
    const id = req.params.id;
    if (req.file) {
        db.query('UPDATE menu_items SET name=?, description=?, price=?, category=?, image=?, image_type=? WHERE id=?',
            [name, description, price, category, req.file.buffer, req.file.mimetype, id], (err) => {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ message: 'تم التحديث بنجاح' });
        });
    } else {
        db.query('UPDATE menu_items SET name=?, description=?, price=?, category=? WHERE id=?',
            [name, description, price, category, id], (err) => {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ message: 'تم التحديث بنجاح' });
        });
    }
});

app.delete('/api/admin/menu/:id', authenticateToken, (req, res) => {
    db.query('DELETE FROM menu_items WHERE id=?', [req.params.id], (err) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ message: 'تم الحذف بنجاح' });
    });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`✅ السيرفر شغال على http://localhost:${PORT}`);
});