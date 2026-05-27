require('dotenv').config();
const express    = require('express');
const helmet     = require('helmet');
const rateLimit  = require('express-rate-limit');
const compression= require('compression');
const initSqlJs  = require('sql.js');
const bcrypt     = require('bcryptjs');
const jwt        = require('jsonwebtoken');
const multer     = require('multer');
const path       = require('path');
const fs         = require('fs');

/* ── JWT SECRET ── */
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
    console.error('[FATAL] JWT_SECRET environment variable is not set. Server will not start.');
    process.exit(1);
}

/* ── PATHS ── */
const DATA_DIR   = path.join(__dirname, 'data');
const DB_PATH    = path.join(DATA_DIR, 'restaurant.db');
const UPLOADS_DIR= path.join(__dirname, 'uploads');
const IMAGES_DIR = path.join(UPLOADS_DIR, 'images');
[DATA_DIR, UPLOADS_DIR, IMAGES_DIR].forEach(d => { if (!fs.existsSync(d)) fs.mkdirSync(d, { recursive: true }); });

/* ── APP ── */
const app = express();
app.disable('x-powered-by');

/* ── SECURITY HEADERS (helmet) ── */
app.use(helmet({
    contentSecurityPolicy: false,
    crossOriginEmbedderPolicy: false,
    crossOriginResourcePolicy: { policy: 'cross-origin' },
}));

/* ── GZIP COMPRESSION ── */
app.use(compression());

/* ── BODY LIMITS ── */
app.use(express.json({ limit: '50kb' }));
app.use(express.urlencoded({ extended: false, limit: '50kb' }));

/* ── RATE LIMITS ── */
// General API limit
const apiLimit = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 200,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'طلبات كثيرة، حاول لاحقاً' },
    skip: (req) => !req.path.startsWith('/api/')
});

// Strict limit on login — prevent brute force
const loginLimit = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'محاولات كثيرة، انتظر 15 دقيقة' },
});

// Public review submission limit
const reviewLimit = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 5,
    message: { error: 'تم إرسال تقييمك مسبقاً، حاول بعد ساعة' },
});

app.use(apiLimit);

/* ── STATIC FILES with cache headers ── */
app.use('/fonts', express.static(path.join(__dirname, 'fonts'), {
    maxAge: '30d',
    immutable: true,
    etag: true,
}));
app.use('/uploads', express.static(UPLOADS_DIR, {
    maxAge: '7d',
    immutable: true,
    etag: true,
}));

/* ── DATABASE ── */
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

/* ── PUBLIC SETTINGS CACHE (30 sec) ── */
let settingsCache = null;
let settingsCacheTime = 0;
function getPublicSettings() {
    if (settingsCache && Date.now() - settingsCacheTime < 30000) return settingsCache;
    const keys = ['name_ar','name_en','subtitle','social_instagram','social_snapchat',
                  'social_whatsapp','social_facebook','social_tiktok','social_googlemaps',
                  'social_instagram_icon','social_snapchat_icon','social_whatsapp_icon',
                  'social_facebook_icon','social_tiktok_icon','social_googlemaps_icon',
                  'primary_color','accent_color','bg_color'];
    const result = {};
    keys.forEach(k => {
        const row = queryOne('SELECT value FROM settings WHERE key = ?', [k]);
        result[k] = row ? row.value : '';
    });
    settingsCache = result;
    settingsCacheTime = Date.now();
    return result;
}
function invalidateSettingsCache() { settingsCache = null; }

/* ── FILE UPLOADS ── */
const imageStorage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, IMAGES_DIR),
    filename:    (req, file, cb) => cb(null, Date.now() + path.extname(file.originalname))
});
const uploadImage = multer({
    storage: imageStorage,
    limits: { fileSize: 5 * 1024 * 1024 },
    fileFilter: (req, file, cb) =>
        /^image\/(jpeg|png|webp|gif)$/.test(file.mimetype) ? cb(null, true) : cb(new Error('صورة فقط'))
});

const videoStorage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, UPLOADS_DIR),
    filename: (req, file, cb) => {
        fs.readdirSync(UPLOADS_DIR).forEach(f => {
            if (f.startsWith('menu-video')) try { fs.unlinkSync(path.join(UPLOADS_DIR, f)); } catch {}
        });
        cb(null, 'menu-video' + path.extname(file.originalname));
    }
});
const uploadVideo = multer({
    storage: videoStorage,
    limits: { fileSize: 200 * 1024 * 1024 },
    fileFilter: (req, file, cb) =>
        file.mimetype.startsWith('video/') ? cb(null, true) : cb(new Error('فيديو فقط'))
});

/* ── AUTH MIDDLEWARE ── */
const auth = (req, res, next) => {
    const header = req.headers['authorization'];
    const token  = header?.startsWith('Bearer ') ? header.slice(7) : null;
    if (!token) return res.status(401).json({ error: 'غير مصرح' });
    jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] }, (err, user) => {
        if (err) return res.status(403).json({ error: 'جلسة منتهية' });
        req.user = user;
        next();
    });
};

/* ── HELPERS ── */
const escStr = v => (typeof v === 'string' ? v.trim().slice(0, 500) : '');
const validStar = v => Number.isInteger(+v) && +v >= 1 && +v <= 5;
const HEX_RE = /^#[0-9a-fA-F]{3}([0-9a-fA-F]{3})?$/;

/* ═══════════════════════════════════════════
   PAGE ROUTES
═══════════════════════════════════════════ */
app.get('/',               (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/menu',           (req, res) => res.sendFile(path.join(__dirname, 'menu.html')));
app.get('/rate',           (req, res) => res.sendFile(path.join(__dirname, 'rate.html')));
app.get('/admin',          (req, res) => res.sendFile(path.join(__dirname, 'admin-login.html')));
app.get('/admin/dashboard',(req, res) => res.sendFile(path.join(__dirname, 'dashboard.html')));

/* ═══════════════════════════════════════════
   PUBLIC API
═══════════════════════════════════════════ */
app.get('/api/menu', (req, res) => {
    const items = queryAll(`
        SELECT id, name, name_en, description, price, category, image_url
        FROM menu_items ORDER BY category, name
    `);
    res.set('Cache-Control', 'public, max-age=30');
    res.json(items);
});

app.get('/api/public-settings', (req, res) => {
    res.set('Cache-Control', 'public, max-age=30');
    res.json(getPublicSettings());
});

app.get('/api/settings', (req, res) => {
    const setting = queryOne("SELECT value FROM settings WHERE key = 'video_filename'");
    let hasVideo = false, videoUrl = null;
    if (setting) {
        const vpath = path.join(UPLOADS_DIR, setting.value);
        if (fs.existsSync(vpath)) { hasVideo = true; videoUrl = '/uploads/' + setting.value; }
    }
    res.set('Cache-Control', 'no-store');
    res.json({ hasVideo, videoUrl });
});

app.get('/api/categories', (req, res) => {
    res.set('Cache-Control', 'public, max-age=60');
    res.json(queryAll('SELECT name, icon FROM categories ORDER BY name'));
});

app.post('/api/reviews', reviewLimit, (req, res) => {
    const { food_stars, staff_stars, service_stars, clean_stars, comment } = req.body;
    if (!food_stars || !staff_stars || !service_stars || !clean_stars)
        return res.status(400).json({ error: 'جميع التقييمات مطلوبة' });
    if (![food_stars, staff_stars, service_stars, clean_stars].every(validStar))
        return res.status(400).json({ error: 'التقييم يجب أن يكون من 1 إلى 5' });
    const safeComment = escStr(comment).slice(0, 300);
    run('INSERT INTO reviews (food_stars, staff_stars, service_stars, clean_stars, comment) VALUES (?,?,?,?,?)',
        [+food_stars, +staff_stars, +service_stars, +clean_stars, safeComment]);
    res.json({ message: 'تم إرسال التقييم بنجاح' });
});

/* ═══════════════════════════════════════════
   ADMIN AUTH
═══════════════════════════════════════════ */
app.post('/api/admin/login', loginLimit, (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ error: 'بيانات ناقصة' });
    const user = queryOne('SELECT id, username, password_hash FROM admin_users WHERE username = ?', [escStr(username)]);
    if (!user || !bcrypt.compareSync(String(password), user.password_hash))
        return res.status(401).json({ error: 'بيانات دخول خاطئة' });
    const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { algorithm: 'HS256', expiresIn: '12h' });
    res.json({ token, username: user.username });
});

/* ═══════════════════════════════════════════
   ADMIN API (protected)
═══════════════════════════════════════════ */
app.get('/api/admin/me', auth, (req, res) => {
    const user = queryOne('SELECT username FROM admin_users WHERE id = ?', [req.user.id]);
    res.json({ username: user ? user.username : '' });
});

app.get('/api/admin/stats', auth, (req, res) => {
    const count = queryOne('SELECT COUNT(*) as total FROM menu_items');
    res.json({ totalItems: count.total });
});

app.get('/api/admin/menu', auth, (req, res) => {
    res.json(queryAll('SELECT id, name, name_en, description, price, category, image_url FROM menu_items ORDER BY id'));
});

app.post('/api/admin/menu', auth, uploadImage.single('image'), (req, res) => {
    const name     = escStr(req.body.name);
    const name_en  = escStr(req.body.name_en);
    const desc     = escStr(req.body.description);
    const price    = parseFloat(req.body.price);
    const category = escStr(req.body.category) || 'عام';
    if (!name || isNaN(price)) return res.status(400).json({ error: 'الاسم والسعر مطلوبان' });
    const image_url = req.file ? '/uploads/images/' + req.file.filename : null;
    run('INSERT INTO menu_items (name, name_en, description, price, category, image_url) VALUES (?,?,?,?,?,?)',
        [name, name_en, desc, price, category, image_url]);
    res.json({ id: lastInsertId(), message: 'تمت الإضافة بنجاح' });
});

app.put('/api/admin/menu/:id', auth, uploadImage.single('image'), (req, res) => {
    const id       = parseInt(req.params.id);
    const name     = escStr(req.body.name);
    const name_en  = escStr(req.body.name_en);
    const desc     = escStr(req.body.description);
    const price    = parseFloat(req.body.price);
    const category = escStr(req.body.category) || 'عام';
    if (!name || isNaN(price)) return res.status(400).json({ error: 'الاسم والسعر مطلوبان' });
    if (req.file) {
        const old = queryOne('SELECT image_url FROM menu_items WHERE id = ?', [id]);
        if (old?.image_url) { const p = path.join(__dirname, old.image_url); if (fs.existsSync(p)) try { fs.unlinkSync(p); } catch {} }
        run('UPDATE menu_items SET name=?,name_en=?,description=?,price=?,category=?,image_url=? WHERE id=?',
            [name, name_en, desc, price, category, '/uploads/images/'+req.file.filename, id]);
    } else {
        run('UPDATE menu_items SET name=?,name_en=?,description=?,price=?,category=? WHERE id=?',
            [name, name_en, desc, price, category, id]);
    }
    res.json({ message: 'تم التحديث بنجاح' });
});

app.delete('/api/admin/menu/:id', auth, (req, res) => {
    const id   = parseInt(req.params.id);
    const item = queryOne('SELECT image_url FROM menu_items WHERE id = ?', [id]);
    if (item?.image_url) { const p = path.join(__dirname, item.image_url); if (fs.existsSync(p)) try { fs.unlinkSync(p); } catch {} }
    run('DELETE FROM menu_items WHERE id=?', [id]);
    res.json({ message: 'تم الحذف بنجاح' });
});

app.post('/api/admin/settings', auth, (req, res) => {
    const allowed = ['name_ar','name_en','subtitle','social_instagram','social_snapchat',
                     'social_whatsapp','social_facebook','social_tiktok','social_googlemaps',
                     'social_instagram_icon','social_snapchat_icon','social_whatsapp_icon',
                     'social_facebook_icon','social_tiktok_icon','social_googlemaps_icon',
                     'primary_color','accent_color','bg_color'];
    Object.entries(req.body).forEach(([k, v]) => {
        if (!allowed.includes(k)) return;
        if (['primary_color','accent_color','bg_color'].includes(k) && !HEX_RE.test(v)) return;
        run('INSERT OR REPLACE INTO settings (key, value) VALUES (?,?)', [k, escStr(v)]);
    });
    invalidateSettingsCache();
    res.json({ message: 'تم الحفظ' });
});

app.put('/api/admin/credentials', auth, (req, res) => {
    const { username, current_password, new_password } = req.body;
    if (!username || !current_password || !new_password)
        return res.status(400).json({ error: 'جميع الحقول مطلوبة' });
    if (String(new_password).length < 6)
        return res.status(400).json({ error: 'كلمة السر يجب أن تكون 6 أحرف على الأقل' });
    const user = queryOne('SELECT id, password_hash FROM admin_users WHERE id = ?', [req.user.id]);
    if (!user || !bcrypt.compareSync(String(current_password), user.password_hash))
        return res.status(401).json({ error: 'كلمة السر الحالية غير صحيحة' });
    const taken = queryOne('SELECT id FROM admin_users WHERE username = ? AND id != ?', [escStr(username), req.user.id]);
    if (taken) return res.status(400).json({ error: 'اسم المستخدم مستخدم مسبقاً' });
    run('UPDATE admin_users SET username=?, password_hash=? WHERE id=?',
        [escStr(username), bcrypt.hashSync(String(new_password), 12), req.user.id]);
    res.json({ message: 'تم التحديث بنجاح' });
});

app.delete('/api/admin/reviews', auth, (req, res) => {
    db.exec('DELETE FROM reviews');
    saveDB();
    res.json({ message: 'تم مسح جميع التقييمات' });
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
    const name = escStr(req.body.name);
    const icon = escStr(req.body.icon) || 'fa-utensils';
    if (!name) return res.status(400).json({ error: 'الاسم مطلوب' });
    run('INSERT OR REPLACE INTO categories (name, icon) VALUES (?,?)', [name, icon]);
    res.json({ message: 'تم الحفظ' });
});

app.post('/api/admin/video', auth, uploadVideo.single('video'), (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'لم يتم رفع فيديو' });
    run("INSERT OR REPLACE INTO settings (key, value) VALUES ('video_filename', ?)", [req.file.filename]);
    invalidateSettingsCache();
    res.json({ message: 'تم رفع الفيديو بنجاح', videoUrl: '/uploads/' + req.file.filename });
});

/* ═══════════════════════════════════════════
   GLOBAL ERROR HANDLER
═══════════════════════════════════════════ */
app.use((err, req, res, next) => {
    if (err.code === 'LIMIT_FILE_SIZE') return res.status(413).json({ error: 'حجم الملف كبير جداً' });
    res.status(500).json({ error: 'حدث خطأ، حاول لاحقاً' });
});

/* ═══════════════════════════════════════════
   DATABASE INIT
═══════════════════════════════════════════ */
initSqlJs().then(SQL => {
    db = fs.existsSync(DB_PATH)
        ? new SQL.Database(fs.readFileSync(DB_PATH))
        : new SQL.Database();

    db.run(`
        CREATE TABLE IF NOT EXISTS menu_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            name_en TEXT DEFAULT '',
            description TEXT DEFAULT '',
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

    try { db.run('ALTER TABLE menu_items ADD COLUMN name_en TEXT DEFAULT \'\''); saveDB(); } catch {}
    saveDB();

    if (!queryOne('SELECT id FROM admin_users WHERE username = ?', ['admin'])) {
        run('INSERT INTO admin_users (username, password_hash) VALUES (?,?)',
            ['admin', bcrypt.hashSync('admin123', 12)]);
    }

    const PORT = process.env.PORT || 5000;
    app.listen(PORT, () => console.log(`✓ Server running on port ${PORT}`));
}).catch(err => {
    console.error('[FATAL] DB init failed:', err.message);
    process.exit(1);
});
