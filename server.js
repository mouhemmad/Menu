require('dotenv').config();
const express = require('express');
const initSqlJs = require('sql.js');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const path = require('path');
const fs = require('fs');

const app = express();
app.use(express.json());
app.use(express.static(__dirname));

const JWT_SECRET = process.env.JWT_SECRET || 'secret_key_2024';
const DATA_DIR = path.join(__dirname, 'data');
const DB_PATH = path.join(DATA_DIR, 'restaurant.db');
const UPLOADS_DIR = path.join(__dirname, 'uploads');
const IMAGES_DIR = path.join(UPLOADS_DIR, 'images');

[DATA_DIR, UPLOADS_DIR, IMAGES_DIR].forEach(dir => {
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
});

let db;

function saveDB() {
    const data = db.export();
    fs.writeFileSync(DB_PATH, Buffer.from(data));
}

function queryAll(sql, params = []) {
    const stmt = db.prepare(sql);
    if (params.length) stmt.bind(params);
    const rows = [];
    while (stmt.step()) rows.push(stmt.getAsObject());
    stmt.free();
    return rows;
}

function queryOne(sql, params = []) {
    const stmt = db.prepare(sql);
    if (params.length) stmt.bind(params);
    let row = null;
    if (stmt.step()) row = stmt.getAsObject();
    stmt.free();
    return row;
}

function run(sql, params = []) {
    db.run(sql, params);
    saveDB();
}

function lastInsertId() {
    return db.exec('SELECT last_insert_rowid()')[0].values[0][0];
}

const imageStorage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, IMAGES_DIR),
    filename: (req, file, cb) => cb(null, Date.now() + path.extname(file.originalname))
});
const uploadImage = multer({
    storage: imageStorage,
    limits: { fileSize: 10 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        if (/image/.test(file.mimetype)) cb(null, true);
        else cb(new Error('يجب أن يكون ملف صورة'));
    }
});

const videoStorage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, UPLOADS_DIR),
    filename: (req, file, cb) => {
        fs.readdirSync(UPLOADS_DIR).forEach(f => {
            if (f.startsWith('menu-video')) {
                try { fs.unlinkSync(path.join(UPLOADS_DIR, f)); } catch (e) {}
            }
        });
        cb(null, 'menu-video' + path.extname(file.originalname));
    }
});
const uploadVideo = multer({
    storage: videoStorage,
    limits: { fileSize: 500 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        if (file.mimetype.startsWith('video/')) cb(null, true);
        else cb(new Error('يجب أن يكون ملف فيديو'));
    }
});

const auth = (req, res, next) => {
    const token = req.headers['authorization']?.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'غير مصرح' });
    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: 'توكن غير صالح' });
        req.user = user;
        next();
    });
};

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/menu', (req, res) => res.sendFile(path.join(__dirname, 'menu.html')));
app.get('/rate', (req, res) => res.sendFile(path.join(__dirname, 'rate.html')));
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'admin-login.html')));
app.get('/admin/dashboard', (req, res) => res.sendFile(path.join(__dirname, 'dashboard.html')));

app.get('/api/menu', (req, res) => {
    const items = queryAll(`
        SELECT id, name, name_en, description, price, category, image_url
        FROM menu_items
        ORDER BY category, name
    `);
    res.json(items);
});

app.get('/api/public-settings', (req, res) => {
    const keys = ['name_ar', 'name_en', 'subtitle', 'social_instagram', 'social_snapchat',
                  'social_whatsapp', 'social_facebook', 'social_tiktok', 'social_googlemaps',
                  'primary_color', 'accent_color', 'bg_color'];
    const result = {};
    keys.forEach(k => {
        const row = queryOne('SELECT value FROM settings WHERE key = ?', [k]);
        result[k] = row ? row.value : '';
    });
    res.json(result);
});

app.get('/api/settings', (req, res) => {
    const setting = queryOne("SELECT value FROM settings WHERE key = 'video_filename'");
    let hasVideo = false;
    let videoUrl = null;
    if (setting) {
        const vpath = path.join(UPLOADS_DIR, setting.value);
        if (fs.existsSync(vpath)) {
            hasVideo = true;
            videoUrl = '/uploads/' + setting.value;
        }
    }
    res.json({ hasVideo, videoUrl });
});

app.post('/api/admin/login', (req, res) => {
    const { username, password } = req.body;
    const user = queryOne('SELECT * FROM admin_users WHERE username = ?', [username]);
    if (!user || !bcrypt.compareSync(password, user.password_hash)) {
        return res.status(401).json({ error: 'بيانات دخول خاطئة' });
    }
    const token = jwt.sign({ id: user.id, username }, JWT_SECRET, { expiresIn: '24h' });
    res.json({ token, username });
});

app.get('/api/admin/stats', auth, (req, res) => {
    const count = queryOne('SELECT COUNT(*) as total FROM menu_items');
    res.json({ totalItems: count.total });
});

app.get('/api/admin/menu', auth, (req, res) => {
    const items = queryAll('SELECT id, name, description, price, category, image_url FROM menu_items ORDER BY id');
    res.json(items);
});

app.post('/api/admin/menu', auth, uploadImage.single('image'), (req, res) => {
    const { name, name_en, description, price, category } = req.body;
    const image_url = req.file ? '/uploads/images/' + req.file.filename : null;
    run('INSERT INTO menu_items (name, name_en, description, price, category, image_url) VALUES (?, ?, ?, ?, ?, ?)',
        [name, name_en || '', description || '', parseFloat(price), category || 'عام', image_url]);
    const id = lastInsertId();
    res.json({ id, message: 'تمت الإضافة بنجاح' });
});

app.put('/api/admin/menu/:id', auth, uploadImage.single('image'), (req, res) => {
    const { name, name_en, description, price, category } = req.body;
    const id = parseInt(req.params.id);
    if (req.file) {
        const old = queryOne('SELECT image_url FROM menu_items WHERE id = ?', [id]);
        if (old?.image_url) {
            const oldPath = path.join(__dirname, old.image_url);
            if (fs.existsSync(oldPath)) try { fs.unlinkSync(oldPath); } catch (e) {}
        }
        const image_url = '/uploads/images/' + req.file.filename;
        run('UPDATE menu_items SET name=?, name_en=?, description=?, price=?, category=?, image_url=? WHERE id=?',
            [name, name_en || '', description || '', parseFloat(price), category || 'عام', image_url, id]);
    } else {
        run('UPDATE menu_items SET name=?, name_en=?, description=?, price=?, category=? WHERE id=?',
            [name, name_en || '', description || '', parseFloat(price), category || 'عام', id]);
    }
    res.json({ message: 'تم التحديث بنجاح' });
});

app.delete('/api/admin/menu/:id', auth, (req, res) => {
    const id = parseInt(req.params.id);
    const item = queryOne('SELECT image_url FROM menu_items WHERE id = ?', [id]);
    if (item?.image_url) {
        const imgPath = path.join(__dirname, item.image_url);
        if (fs.existsSync(imgPath)) try { fs.unlinkSync(imgPath); } catch (e) {}
    }
    run('DELETE FROM menu_items WHERE id=?', [id]);
    res.json({ message: 'تم الحذف بنجاح' });
});

app.get('/api/categories', (req, res) => {
    const cats = queryAll('SELECT name, icon FROM categories ORDER BY name');
    res.json(cats);
});

app.get('/api/admin/me', auth, (req, res) => {
    const user = queryOne('SELECT username FROM admin_users WHERE id = ?', [req.user.id]);
    res.json({ username: user ? user.username : '' });
});

app.delete('/api/admin/reviews', auth, (req, res) => {
    db.exec('DELETE FROM reviews');
    saveDB();
    res.json({ message: 'تم مسح جميع التقييمات' });
});

app.put('/api/admin/credentials', auth, (req, res) => {
    const { username, current_password, new_password } = req.body;
    if (!username || !current_password || !new_password) {
        return res.status(400).json({ error: 'جميع الحقول مطلوبة' });
    }
    const user = queryOne('SELECT * FROM admin_users WHERE id = ?', [req.user.id]);
    if (!user || !bcrypt.compareSync(current_password, user.password_hash)) {
        return res.status(401).json({ error: 'كلمة السر الحالية غير صحيحة' });
    }
    const existingUser = queryOne('SELECT id FROM admin_users WHERE username = ? AND id != ?', [username, req.user.id]);
    if (existingUser) return res.status(400).json({ error: 'اسم المستخدم مستخدم مسبقاً' });
    const hash = bcrypt.hashSync(new_password, 10);
    run('UPDATE admin_users SET username = ?, password_hash = ? WHERE id = ?', [username, hash, req.user.id]);
    res.json({ message: 'تم تحديث بيانات الدخول بنجاح' });
});

app.post('/api/admin/settings', auth, (req, res) => {
    const allowed = ['name_ar', 'name_en', 'subtitle', 'social_instagram', 'social_snapchat',
                     'social_whatsapp', 'social_facebook', 'social_tiktok', 'social_googlemaps',
                     'primary_color', 'accent_color', 'bg_color'];
    Object.entries(req.body).forEach(([k, v]) => {
        if (allowed.includes(k)) run('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)', [k, v]);
    });
    res.json({ message: 'تم الحفظ' });
});

app.post('/api/reviews', (req, res) => {
    const { food_stars, staff_stars, service_stars, clean_stars, comment } = req.body;
    if (!food_stars || !staff_stars || !service_stars || !clean_stars) {
        return res.status(400).json({ error: 'جميع التقييمات مطلوبة' });
    }
    const validStar = v => Number.isInteger(parseInt(v)) && parseInt(v) >= 1 && parseInt(v) <= 5;
    if (!validStar(food_stars) || !validStar(staff_stars) || !validStar(service_stars) || !validStar(clean_stars)) {
        return res.status(400).json({ error: 'التقييم يجب أن يكون من 1 إلى 5' });
    }
    run('INSERT INTO reviews (food_stars, staff_stars, service_stars, clean_stars, comment) VALUES (?, ?, ?, ?, ?)',
        [parseInt(food_stars), parseInt(staff_stars), parseInt(service_stars), parseInt(clean_stars), comment || '']);
    res.json({ message: 'تم إرسال التقييم بنجاح' });
});

app.get('/api/admin/reviews/stats', auth, (req, res) => {
    const totals = queryOne(`
        SELECT COUNT(*) as total,
               ROUND(AVG(food_stars),1) as avg_food,
               ROUND(AVG(staff_stars),1) as avg_staff,
               ROUND(AVG(service_stars),1) as avg_service,
               ROUND(AVG(clean_stars),1) as avg_clean,
               ROUND(AVG((food_stars+staff_stars+service_stars+clean_stars)/4.0),1) as avg_overall
        FROM reviews
    `);
    const dist = queryAll(`
        SELECT stars, COUNT(*) as count FROM (
            SELECT food_stars as stars FROM reviews UNION ALL
            SELECT staff_stars FROM reviews UNION ALL
            SELECT service_stars FROM reviews UNION ALL
            SELECT clean_stars FROM reviews
        ) GROUP BY stars ORDER BY stars DESC
    `);
    const recent = queryAll(`
        SELECT food_stars, staff_stars, service_stars, clean_stars, comment, created_at
        FROM reviews ORDER BY id DESC LIMIT 10
    `);
    res.json({ totals, dist, recent });
});

app.post('/api/admin/category-icon', auth, (req, res) => {
    const { name, icon } = req.body;
    if (!name) return res.status(400).json({ error: 'الاسم مطلوب' });
    run('INSERT OR REPLACE INTO categories (name, icon) VALUES (?, ?)', [name, icon || 'fa-utensils']);
    res.json({ message: 'تم الحفظ' });
});

app.post('/api/admin/video', auth, uploadVideo.single('video'), (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'لم يتم رفع فيديو' });
    run("INSERT OR REPLACE INTO settings (key, value) VALUES ('video_filename', ?)", [req.file.filename]);
    res.json({ message: 'تم رفع الفيديو بنجاح', videoUrl: '/uploads/' + req.file.filename });
});

initSqlJs().then(SQL => {
    db = fs.existsSync(DB_PATH)
        ? new SQL.Database(fs.readFileSync(DB_PATH))
        : new SQL.Database();

    db.run(`
        CREATE TABLE IF NOT EXISTS menu_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT,
            price REAL NOT NULL,
            category TEXT DEFAULT 'عام',
            image_url TEXT
        );
        CREATE TABLE IF NOT EXISTS admin_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT
        );
        CREATE TABLE IF NOT EXISTS categories (
            name TEXT PRIMARY KEY,
            icon TEXT DEFAULT 'fa-utensils'
        );
        CREATE TABLE IF NOT EXISTS ratings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            item_id INTEGER NOT NULL,
            stars INTEGER NOT NULL,
            created_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            food_stars INTEGER NOT NULL,
            staff_stars INTEGER NOT NULL,
            service_stars INTEGER NOT NULL,
            clean_stars INTEGER NOT NULL,
            comment TEXT DEFAULT '',
            created_at TEXT DEFAULT (datetime('now'))
        );
    `);
    try { db.run('ALTER TABLE menu_items ADD COLUMN name_en TEXT'); saveDB(); } catch(e) {}
    saveDB();

    const adminExists = queryOne('SELECT id FROM admin_users WHERE username = ?', ['admin']);
    if (!adminExists) {
        const hash = bcrypt.hashSync('admin123', 10);
        run('INSERT INTO admin_users (username, password_hash) VALUES (?, ?)', ['admin', hash]);
    }

    const PORT = process.env.PORT || 5000;
    app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
}).catch(err => {
    console.error('DB init error:', err);
    process.exit(1);
});
