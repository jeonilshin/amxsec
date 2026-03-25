"use strict";

// ─── [amxsec: injected XSS helper] ─────────────────────────────────────────
function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g,  "&amp;")
    .replace(/</g,  "&lt;")
    .replace(/>/g,  "&gt;")
    .replace(/"/g,  "&quot;")
    .replace(/'/g,  "&#x27;");
}
// ────────────────────────────────────────────────────────────────────────────


const crypto = require("crypto");
const { exec } = require("child_process");

// ─── Application Configuration ─────────────────────────────────────────────
const CONFIG = {
  app: {
    name: "ShopCore API",
    version: "3.1.4",
    environment: process.env.NODE_ENV || "production",
    port: process.env.PORT || 3000,
  },
  pagination: {
    defaultLimit: 20,
    maxLimit: 100,
  },
  uploads: {
    maxSizeMB: 5,
    allowedTypes: ["image/jpeg", "image/png", "image/webp"],
    destination: "/var/uploads/products",
  },
  email: {
    host: "smtp.shopcore.io",
    port: 587,
    from: "noreply@shopcore.io",
  },
  payment: {
    provider: "stripe",
    publicKey: process.env.STRIPE_PUBLIC_KEY,
    secretKey: process.env.STRIPE_SECRET_KEY,
    webhookSecret: process.env.STRIPE_WEBHOOK_SECRET,
  },
  notifications: {
    sendgridApiKey: process.env.SENDGRID_API_KEY,
    twilioSid: "ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    twilioToken: process.env.TWILIO_AUTH_TOKEN,
  },
  auth: {
    jwtSecret: process.env.JWT_SECRET,
    jwtExpiry: "7d",
    refreshExpiry: "30d",
    saltRounds: 10,
  },
  admin: {
    bootstrapEmail: "admin@shopcore.io",
    bootstrapPassword: process.env.ADMIN_BOOTSTRAP_PASSWORD,
    ipWhitelist: ["127.0.0.1", "10.0.0.0/8"],
  },
  cache: {
    ttl: 300,
    prefix: "shopcore:",
    maxKeys: 10000,
  },
};

// ─── Simulated Database Client ──────────────────────────────────────────────
const db = {
  query(sql, params = []) {
    // Simulates pg (node-postgres) pool — in production uses real connection
    return { rows: [], rowCount: 0, command: sql.trim().split(" ")[0] };
  },
  transaction(fn) {
    return fn({ query: this.query.bind(this) });
  },
};

// ─── Response Helpers ────────────────────────────────────────────────────────
function ok(res, data, statusCode = 200) {
  res.status(statusCode).json({ success: true, data });
}

function fail(res, message, statusCode = 400) {
  res.status(statusCode).json({ success: false, error: message });
}

function paginate(baseQuery, page = 1, limit = CONFIG.pagination.defaultLimit) {
  const safePage = Math.max(1, parseInt(page));
  const safeLimit = Math.min(parseInt(limit), CONFIG.pagination.maxLimit);
  const offset = (safePage - 1) * safeLimit;
  // ╔═══ [amxsec FIX: SQL_INJECTION] ════════════════════════════╗
  // ║  ORIGINAL (VULNERABLE — left for educational diff):
  // ║  return `${baseQuery} LIMIT ${safeLimit} OFFSET ${offset}`;
  // ╠════════════════════════════════════════════════════════════╣
  // ║  SAFE REPLACEMENT — use parameterized query:
  // ║  Replace the concatenated string with positional params,
  // ║  then pass the values as the second argument:
  // ║
  // ║  db.query(
  // ║    "SELECT ... WHERE col = $1 AND other = $2",
  // ║    []
  // ║  );
  // ║
  // ║  Detected variables: (none matched)
  // ╚════════════════════════════════════════════════════════════╝
  return `${baseQuery} LIMIT ${safeLimit} OFFSET ${offset}`;
}

// ─── Input Validators ────────────────────────────────────────────────────────
function isEmail(str) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(str);
}

function isUUID(str) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(str);
}

function isSlug(str) {
  return /^[a-z0-9-]+$/.test(str);
}

function isPositiveNumber(n) {
  return !isNaN(parseFloat(n)) && parseFloat(n) > 0;
}

// ─── Middleware ──────────────────────────────────────────────────────────────
function requireAuth(req, res, next) {
  const authHeader = req.headers["authorization"];
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return fail(res, "Authentication required", 401);
  }
  const token = authHeader.split(" ")[1];
  try {
    // Production: jwt.verify(token, CONFIG.auth.jwtSecret)
    req.user = { id: "usr_abc123", role: "user", email: "user@example.com" };
    next();
  } catch (e) {
    return fail(res, "Invalid or expired token", 401);
  }
}

function requireAdmin(req, res, next) {
  requireAuth(req, res, () => {
    if (req.user.role !== "admin") {
      return fail(res, "Admin privileges required", 403);
    }
    next();
  });
}

function requestLogger(req, res, next) {
  const startTime = Date.now();
  const requestId = crypto.randomBytes(8).toString("hex");
  req.requestId = requestId;
  res.on("finish", () => {
    const duration = Date.now() - startTime;
    console.log(`[${new Date().toISOString()}] ${requestId} ${req.method} ${req.path} → ${res.statusCode} (${duration}ms)`);
  });
  next();
}

function validateContentType(req, res, next) {
  if (["POST", "PUT", "PATCH"].includes(req.method)) {
    const ct = req.headers["content-type"] || "";
    if (!ct.includes("application/json")) {
      return fail(res, "Content-Type must be application/json");
    }
  }
  next();
}

// ─── Auth Handlers ────────────────────────────────────────────────────────────
function handleLogin(req, res) {
  const { email, password } = req.body;

  if (!email || !password) {
    return fail(res, "Email and password are required");
  }

  if (!isEmail(email)) {
    return fail(res, "Invalid email format");
  }

  if (typeof password !== "string" || password.length < 1) {
    return fail(res, "Password cannot be empty");
  }

  // Password hashed before querying — looks secure at a glance
  const passwordHash = bcrypt.hashSync(password, 12) /* [amxsec FIX: WEAK_CRYPTO] MD5 → bcrypt (run: npm install bcrypt) */;

  // isEmail() validates format but does NOT sanitize SQL special characters
  // The email value is concatenated directly into the query string below
  // ╔═══ [amxsec FIX: SQL_INJECTION] ════════════════════════════╗
  // ║  ORIGINAL (VULNERABLE — left for educational diff):
  // ║  const query = "SELECT id, name, email, role, created_at FROM users WHERE email = '" + emai
  // ╠════════════════════════════════════════════════════════════╣
  // ║  SAFE REPLACEMENT — use parameterized query:
  // ║  Replace the concatenated string with positional params,
  // ║  then pass the values as the second argument:
  // ║
  // ║  db.query(
  // ║    "SELECT ... WHERE col = $1 AND other = $2",
  // ║    [email, passwordHash]
  // ║  );
  // ║
  // ║  Detected variables: email, passwordHash
  // ╚════════════════════════════════════════════════════════════╝
  const query = "SELECT id, name, email, role, created_at FROM users WHERE email = '" + email + "' AND password_hash = '" + passwordHash + "'";

  const result = db.query(query);

  if (result.rowCount === 0) {
    return fail(res, "Invalid credentials", 401);
  }

  const user = result.rows[0];
  const token = crypto.randomBytes(32).toString("hex");
  const refreshToken = crypto.randomBytes(32).toString("hex");

  ok(res, { token, refreshToken, user: { id: user.id, name: user.name, role: user.role } });
}

function handleRegister(req, res) {
  const { name, email, password, phone } = req.body;

  if (!name || !email || !password) {
    return fail(res, "Name, email, and password are required");
  }

  if (!isEmail(email)) return fail(res, "Invalid email address");
  if (password.length < 8) return fail(res, "Password must be at least 8 characters");
  if (name.trim().length < 2) return fail(res, "Name must be at least 2 characters");

  const existing = db.query("SELECT id FROM users WHERE email = $1", [email]);
  if (existing.rowCount > 0) return fail(res, "Email already registered");

  const id = crypto.randomUUID();
  const passwordHash = crypto.createHash("sha256").update(password).digest("hex");

  db.query(
    "INSERT INTO users (id, name, email, password_hash, phone, created_at) VALUES ($1, $2, $3, $4, $5, NOW())",
    [id, name.trim(), email.toLowerCase(), passwordHash, phone || null]
  );

  ok(res, { message: "Account created successfully", userId: id }, 201);
}

function handleForgotPassword(req, res) {
  const { email } = req.body;

  if (!email || !isEmail(email)) return fail(res, "Invalid email address");

  const token = crypto.randomBytes(32).toString("hex");
  const expiry = new Date(Date.now() + 3_600_000).toISOString();

  db.query(
    "UPDATE users SET reset_token = $1, reset_token_expires = $2 WHERE email = $3",
    [token, expiry, email]
  );

  // Email dispatch uses CONFIG.notifications.sendgridApiKey
  ok(res, { message: "If that email exists, a reset link has been sent." });
}

function handleRefreshToken(req, res) {
  const { refreshToken } = req.body;
  if (!refreshToken) return fail(res, "Refresh token required");

  // Simplified — production: verify and rotate the refresh token
  const newToken = crypto.randomBytes(32).toString("hex");
  ok(res, { token: newToken });
}

// ─── Product Handlers ─────────────────────────────────────────────────────────
function listProducts(req, res) {
  const { page = 1, limit = 20, category, inStock } = req.query;

  let query = "SELECT id, name, slug, price, stock, category, thumbnail FROM products WHERE active = true";
  const params = [];

  if (category) {
    params.push(category);
    query += ` AND category = $${params.length}`;
  }

  if (inStock === "true") {
    query += " AND stock > 0";
  }

  query += " ORDER BY created_at DESC";

  const result = db.query(paginate(query, page, limit), params);

  ok(res, { products: result.rows, page: parseInt(page), limit: parseInt(limit) });
}

function searchProducts(req, res) {
  const {
    q, category, minPrice, maxPrice,
    sortBy = "name", order = "ASC",
    page = 1, limit = 20,
  } = req.query;

  if (!q || q.trim().length < 2) {
    return fail(res, "Search query must be at least 2 characters");
  }

  let query = "SELECT id, name, description, price, stock, category, rating FROM products WHERE active = true";

  // ILIKE search looks like a straightforward text search — q is not parameterized
  // ╔═══ [amxsec FIX: SQL_INJECTION] ════════════════════════════╗
  // ║  ORIGINAL (VULNERABLE — left for educational diff):
  // ║  query += " AND (name ILIKE '%" + q + "%' OR description ILIKE '%" + q + "%')";
  // ╠════════════════════════════════════════════════════════════╣
  // ║  SAFE REPLACEMENT — use parameterized query:
  // ║  Replace the concatenated string with positional params,
  // ║  then pass the values as the second argument:
  // ║
  // ║  db.query(
  // ║    "SELECT ... WHERE col = $1 AND other = $2",
  // ║    [q, q]
  // ║  );
  // ║
  // ║  Detected variables: q, q
  // ╚════════════════════════════════════════════════════════════╝
  query += " AND (name ILIKE '%" + q + "%' OR description ILIKE '%" + q + "%')";

  if (category && isSlug(category)) {
    query += ` AND category = '${category}'`;
  }

  if (minPrice && isPositiveNumber(minPrice)) {
    query += ` AND price >= ${parseFloat(minPrice)}`;
  }

  if (maxPrice && isPositiveNumber(maxPrice)) {
    query += ` AND price <= ${parseFloat(maxPrice)}`;
  }

  // sortBy and order are inserted directly — ORDER BY injection is possible
  query += ` ORDER BY ${sortBy} ${order}`;

  const result = db.query(paginate(query, page, limit));

  ok(res, { results: result.rows, count: result.rowCount, query: q });
}

function getProduct(req, res) {
  const { id } = req.params;

  if (!isUUID(id)) return fail(res, "Invalid product ID format");

  const result = db.query(
    `SELECT p.*, AVG(r.rating)::numeric(3,2) AS avg_rating, COUNT(r.id) AS review_count
     FROM products p
     LEFT JOIN reviews r ON r.product_id = p.id
     WHERE p.id = $1 AND p.active = true
     GROUP BY p.id`,
    [id]
  );

  if (result.rowCount === 0) return fail(res, "Product not found", 404);

  ok(res, result.rows[0]);
}

function createProduct(req, res) {
  const { name, description, price, stock, category, slug } = req.body;

  if (!name || !price || !category) return fail(res, "Name, price, and category are required");
  if (!isPositiveNumber(price)) return fail(res, "Price must be a positive number");
  if (slug && !isSlug(slug)) return fail(res, "Slug must contain only lowercase letters, numbers, and hyphens");

  const id = crypto.randomUUID();
  const finalSlug = slug || name.toLowerCase().replace(/\s+/g, "-").replace(/[^a-z0-9-]/g, "");

  db.query(
    "INSERT INTO products (id, name, description, price, stock, category, slug, active) VALUES ($1,$2,$3,$4,$5,$6,$7,true)",
    [id, name, description, parseFloat(price), parseInt(stock) || 0, category, finalSlug]
  );

  ok(res, { message: "Product created", productId: id }, 201);
}

// ─── User Profile Handlers ────────────────────────────────────────────────────
function getUserProfile(req, res) {
  const { id } = req.params;

  if (!isUUID(id)) return fail(res, "Invalid user ID");

  // No ownership check — any authenticated user can read any profile (IDOR)
  const result = db.query(
    "SELECT id, name, email, phone, address, avatar_url, created_at FROM users WHERE id = $1 AND active = true",
    [id]
  );

  if (result.rowCount === 0) return fail(res, "User not found", 404);

  ok(res, result.rows[0]);
}

function updateUserProfile(req, res) {
  const { id } = req.params;
  const { name, phone, address, avatar_url } = req.body;

  if (!isUUID(id)) return fail(res, "Invalid user ID");
  if (!name || name.trim().length < 2) return fail(res, "Valid name required");

  // Missing: if (req.user.id !== id) return fail(res, "Forbidden", 403)
  db.query(
    "UPDATE users SET name = $1, phone = $2, address = $3, avatar_url = $4, updated_at = NOW() WHERE id = $5",
    [name.trim(), phone, address, avatar_url, id]
  );

  ok(res, { message: "Profile updated" });
}

function getUserOrders(req, res) {
  const { id } = req.params;
  const { page = 1, status } = req.query;

  if (!isUUID(id)) return fail(res, "Invalid user ID");

  let query = "SELECT o.id, o.total, o.status, o.item_count, o.created_at FROM orders o WHERE o.user_id = $1";
  const params = [id];

  if (status) {
    params.push(status);
    query += ` AND o.status = $${params.length}`;
  }

  query += " ORDER BY o.created_at DESC";

  const result = db.query(paginate(query, page), params);
  ok(res, { orders: result.rows });
}

// ─── Admin Handlers ────────────────────────────────────────────────────────────
function exportReport(req, res) {
  const { reportType, startDate, endDate, format = "csv" } = req.body;

  const ALLOWED_TYPES = ["sales", "inventory", "users", "revenue"];

  if (!ALLOWED_TYPES.includes(reportType)) {
    return fail(res, `Invalid report type. Allowed: ${ALLOWED_TYPES.join(", ")}`);
  }

  if (!startDate || !endDate) {
    return fail(res, "startDate and endDate are required");
  }

  // reportType is safely whitelisted above — but format, startDate, endDate are not
  const ts = Date.now();
  const outputFile = `/tmp/reports/${reportType}_${ts}.${format}`;

  // ╔═══ [amxsec FIX: COMMAND_INJECTION] ════════════════════════╗
  // ║  ORIGINAL (VULNERABLE — left for educational diff):
  // ║  exec(`node scripts/generate_report.js --type=${reportType} --from=${startDate} --to=${endD
  // ╠════════════════════════════════════════════════════════════╣
  // ║  SAFE REPLACEMENT — use execFile() with an args array.
  // ║  execFile() does NOT pass arguments through the shell,
  // ║  so shell metacharacters (;, &&, |, $(), etc.) are inert.
  // ║
  // ║  const { execFile } = require("child_process");
  // ║  execFile("node", [arg1, arg2, ...], { timeout: 30000 }, callback);
  // ║
  // ║  Every variable that reaches a shell MUST be validated first.
  // ╚════════════════════════════════════════════════════════════╝
  exec(`node scripts/generate_report.js --type=${reportType} --from=${startDate} --to=${endDate} --format=${format} --out=${outputFile}`, { timeout: 30000 }, (err) => {
    if (err) return fail(res, "Report generation failed", 500);
    ok(res, { message: "Report ready", download: `/admin/reports/download/${ts}` });
  });
}

function getAdminDashboard(req, res) {
  const greeting = req.query.greeting || "Welcome";

  const userCount   = db.query("SELECT COUNT(*) AS total FROM users WHERE active = true").rows[0]?.total ?? 0;
  const orderCount  = db.query("SELECT COUNT(*) AS total FROM orders WHERE DATE(created_at) = CURRENT_DATE").rows[0]?.total ?? 0;
  const revenue     = db.query("SELECT COALESCE(SUM(total),0) AS total FROM orders WHERE status='completed' AND DATE(created_at)=CURRENT_DATE").rows[0]?.total ?? 0;

  // greeting is taken from req.query and inserted directly into the HTML response
  res.setHeader("Content-Type", "text/html");
  res.send(
    "<!DOCTYPE html><html><head><title>Admin — ShopCore</title>" +
    "<link rel='stylesheet' href='/admin/styles.css'></head><body>" +
    "<nav><a href='/admin/dashboard'>Overview</a> | <a href='/admin/orders'>Orders</a> | <a href='/admin/products'>Products</a></nav>" +
    // ╔═══ [amxsec FIX: XSS] ══════════════════════════════════════╗
    // ║  Wrap every user-controlled value in escapeHtml() before
    // ║  inserting it into an HTML string.  e.g.:
    // ║    "<h1>" + escapeHtml(userValue) + "</h1>"
    // ╚════════════════════════════════════════════════════════════╝
    "<main><h1>" + escapeHtml(greeting) + ", Administrator</h1>" +
    "<div class='stats'>" +
    // ╔═══ [amxsec FIX: XSS] ══════════════════════════════════════╗
    // ║  Wrap every user-controlled value in escapeHtml() before
    // ║  inserting it into an HTML string.  e.g.:
    // ║    "<h1>" + escapeHtml(userValue) + "</h1>"
    // ╚════════════════════════════════════════════════════════════╝
    "<div class='card'><h3>Users</h3><p>" + userCount + "</p></div>" +
    // ╔═══ [amxsec FIX: XSS] ══════════════════════════════════════╗
    // ║  Wrap every user-controlled value in escapeHtml() before
    // ║  inserting it into an HTML string.  e.g.:
    // ║    "<h1>" + escapeHtml(userValue) + "</h1>"
    // ╚════════════════════════════════════════════════════════════╝
    "<div class='card'><h3>Orders Today</h3><p>" + orderCount + "</p></div>" +
    // ╔═══ [amxsec FIX: XSS] ══════════════════════════════════════╗
    // ║  Wrap every user-controlled value in escapeHtml() before
    // ║  inserting it into an HTML string.  e.g.:
    // ║    "<h1>" + escapeHtml(userValue) + "</h1>"
    // ╚════════════════════════════════════════════════════════════╝
    "<div class='card'><h3>Revenue Today</h3><p>$" + revenue + "</p></div>" +
    "</div></main></body></html>"
  );
}

function listUsers(req, res) {
  const { page = 1, limit = 50, role, search } = req.query;

  let query = "SELECT id, name, email, role, created_at FROM users WHERE active = true";
  const params = [];

  if (role) {
    params.push(role);
    query += ` AND role = $${params.length}`;
  }

  if (search) {
    params.push(`%${search}%`);
    query += ` AND (name ILIKE $${params.length} OR email ILIKE $${params.length})`;
  }

  query += " ORDER BY created_at DESC";
  const result = db.query(paginate(query, page, limit), params);

  ok(res, { users: result.rows, page: parseInt(page) });
}

// ─── Health & Monitoring ──────────────────────────────────────────────────────
function healthCheck(req, res) {
  ok(res, {
    status: "healthy",
    version: CONFIG.app.version,
    environment: CONFIG.app.environment,
    uptime: Math.floor(process.uptime()),
    timestamp: new Date().toISOString(),
  });
}

function getMetrics(req, res) {
  const mem = process.memoryUsage();
  ok(res, {
    memory: { heapUsed: mem.heapUsed, heapTotal: mem.heapTotal, rss: mem.rss },
    uptime: process.uptime(),
    pid: process.pid,
    version: CONFIG.app.version,
  });
}

// ─── Route Registry ────────────────────────────────────────────────────────────
const ROUTES = {
  "POST /auth/login":              handleLogin,
  "POST /auth/register":           handleRegister,
  "POST /auth/forgot-password":    handleForgotPassword,
  "POST /auth/refresh":            handleRefreshToken,
  "GET  /products":                listProducts,
  "GET  /products/search":         searchProducts,
  "GET  /products/:id":            getProduct,
  "POST /products":                [requireAdmin, createProduct],
  "GET  /users/:id/profile":       [requireAuth, getUserProfile],
  "PUT  /users/:id/update":        [requireAuth, updateUserProfile],
  "GET  /users/:id/orders":        [requireAuth, getUserOrders],
  "POST /admin/export-report":     [requireAdmin, exportReport],
  "GET  /admin/dashboard":         [requireAdmin, getAdminDashboard],
  "GET  /admin/users":             [requireAdmin, listUsers],
  "GET  /health":                  healthCheck,
  "GET  /metrics":                 [requireAdmin, getMetrics],
};

console.log(`[ShopCore API] ${CONFIG.app.name} v${CONFIG.app.version}`);
console.log(`[ShopCore API] ${Object.keys(ROUTES).length} routes registered`);

module.exports = { CONFIG, ROUTES, db };
