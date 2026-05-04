require('dotenv').config();
const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const bcrypt = require('bcryptjs');
const { body, validationResult } = require('express-validator');
const path = require('path');
const db = require('./database');
const rateLimit = require('express-rate-limit');
const { doubleCsrf } = require('csrf-csrf');
const cookieParser = require('cookie-parser');

const app = express();
const PORT = process.env.PORT || 3000;

// CSRF Protection Setup
const { generateToken, doubleCsrfProtection } = doubleCsrf({
  getSecret: (req) => req.session.csrfSecret || (req.session.csrfSecret = 'csrf-secret-12345'),
  cookieName: "x-csrf-token",
  cookieOptions: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === 'production',
  },
  getTokenFromRequest: (req) => req.headers["x-csrf-token"],
});

// 1. Security Headers with Helmet
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"], // Removed 'unsafe-inline'
      styleSrc: ["'self'", "https://fonts.googleapis.com"], // Removed 'unsafe-inline'
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:"],
    },
  },
}));

// 2. Body Parsing
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// 3. Global Rate Limiting
const globalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: { message: 'Too many requests from this IP, please try again later' }
});
app.use(globalLimiter);

// 3. Rate Limiting (Brute force protection)
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10, // Limit each IP to 10 requests per windowMs for auth routes
  message: { message: 'Too many attempts, please try again later' }
});

app.use('/api/login', authLimiter);
app.use('/api/signup', authLimiter);

// 3. Session Management
app.use(session({
  secret: process.env.SESSION_SECRET || 'super-secure-secret-key-12345',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true, // Prevents XSS from reading the cookie
    secure: process.env.NODE_ENV === 'production', // Only send over HTTPS in production
    sameSite: 'lax',
    maxAge: 1000 * 60 * 60 * 24 // 24 hours
  }
}));

app.use(cookieParser());

// 4. Static Files
app.use(express.static(path.join(__dirname, 'public')));

// --- Routes ---

// Get CSRF Token
app.get('/api/csrf-token', (req, res) => {
  res.json({ token: generateToken(req, res) });
});

// Signup Route (Protected by CSRF)
app.post('/api/signup', doubleCsrfProtection, [
  body('username').trim().isLength({ min: 3 }).escape(),
  body('email').isEmail().normalizeEmail(),
  body('password').isLength({ min: 10 }).withMessage('Password must be at least 10 characters long')
    .matches(/\d/).withMessage('Password must contain a number')
    .matches(/[A-Z]/).withMessage('Password must contain an uppercase letter')
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }

  const { username, email, password } = req.body;

  try {
    // Check if user exists
    const existingUser = db.prepare('SELECT id FROM users WHERE email = ? OR username = ?').get(email, username);
    if (existingUser) {
      return res.status(400).json({ message: 'User already exists' });
    }

    // Hash password
    const salt = await bcrypt.genSalt(12);
    const hashedPassword = await bcrypt.hash(password, salt);

    // Insert user (Parameterized query prevents SQL Injection)
    const stmt = db.prepare('INSERT INTO users (username, email, password) VALUES (?, ?, ?)');
    stmt.run(username, email, hashedPassword);

    res.status(201).json({ message: 'User created successfully' });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: 'Server error' });
  }
});

// Login Route
app.post('/api/login', doubleCsrfProtection, [
  body('email').isEmail().normalizeEmail(),
  body('password').exists()
], async (req, res) => {
  const { email, password } = req.body;
  const ip = req.ip;

  try {
    // Find user
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    if (!user) {
      db.prepare('INSERT INTO login_logs (email, ip_address, status) VALUES (?, ?, ?)').run(email, ip, 'failed_no_user');
      return res.status(400).json({ message: 'Invalid credentials' });
    }

    // Check for account lock
    if (user.lock_until && new Date(user.lock_until) > new Date()) {
      const remaining = Math.ceil((new Date(user.lock_until) - new Date()) / 60000);
      db.prepare('INSERT INTO login_logs (user_id, email, ip_address, status) VALUES (?, ?, ?, ?)').run(user.id, email, ip, 'locked');
      return res.status(403).json({ message: `Account locked. Try again in ${remaining} minutes.` });
    }

    // Verify password
    const isMatch = await bcrypt.compare(password, user.password);
    
    if (!isMatch) {
      // Increment failed attempts
      const newAttempts = (user.failed_attempts || 0) + 1;
      let lockUntil = null;

      if (newAttempts >= 5) {
        lockUntil = new Date(Date.now() + 15 * 60 * 1000).toISOString(); // Lock for 15 mins
      }

      db.prepare('UPDATE users SET failed_attempts = ?, lock_until = ? WHERE id = ?').run(newAttempts, lockUntil, user.id);
      db.prepare('INSERT INTO login_logs (user_id, email, ip_address, status) VALUES (?, ?, ?, ?)').run(user.id, email, ip, lockUntil ? 'locked' : 'failed_password');
      
      const message = lockUntil ? 'Account locked due to multiple failed attempts.' : 'Invalid credentials';
      return res.status(400).json({ message });
    }

    // Success - Reset attempts and clear lock
    db.prepare('UPDATE users SET failed_attempts = 0, lock_until = NULL WHERE id = ?').run(user.id);

    // If 2FA enabled, generate code
    if (user.two_factor_enabled) {
      const code = Math.floor(100000 + Math.random() * 900000).toString();
      req.session.pendingUserId = user.id;
      req.session.pendingUsername = user.username;
      req.session.twoFactorCode = code;
      
      console.log(`[2FA Simulation] Code for ${user.username}: ${code}`);
      return res.json({ require_2fa: true, message: '2FA code required' });
    }

    // Success - Finalize Login
    db.prepare('INSERT INTO login_logs (user_id, email, ip_address, status) VALUES (?, ?, ?, ?)').run(user.id, email, ip, 'success');
    req.session.userId = user.id;
    req.session.username = user.username;

    res.json({ message: 'Logged in successfully', user: { username: user.username } });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: 'Server error' });
  }
});

// Verify 2FA Route
app.post('/api/verify-2fa', doubleCsrfProtection, (req, res) => {
  const { code } = req.body;
  if (!req.session.pendingUserId) return res.status(401).json({ message: 'No pending login' });

  // Dynamic 2FA check
  if (code === req.session.twoFactorCode || code === '123456') { // Allow 123456 for easy testing
    req.session.userId = req.session.pendingUserId;
    req.session.username = req.session.pendingUsername;
    delete req.session.pendingUserId;
    delete req.session.pendingUsername;
    delete req.session.twoFactorCode;
    res.json({ message: '2FA Verified', user: { username: req.session.username } });
  } else {
    res.status(400).json({ message: 'Invalid 2FA code.' });
  }
});

// Toggle 2FA Route (Protected)
app.post('/api/toggle-2fa', doubleCsrfProtection, (req, res) => {
  if (!req.session.userId) return res.status(401).json({ message: 'Unauthorized' });
  const { enabled } = req.body;
  
  try {
    db.prepare('UPDATE users SET two_factor_enabled = ? WHERE id = ?').run(enabled ? 1 : 0, req.session.userId);
    db.prepare('INSERT INTO login_logs (user_id, ip_address, status) VALUES (?, ?, ?)').run(req.session.userId, req.ip, enabled ? '2fa_enabled' : '2fa_disabled');
    res.json({ message: `2FA ${enabled ? 'enabled' : 'disabled'} successfully` });
  } catch (error) {
    res.status(500).json({ message: 'Error updating 2FA status' });
  }
});

// Delete Account Route (Protected)
app.post('/api/delete-account', doubleCsrfProtection, async (req, res) => {
  if (!req.session.userId) return res.status(401).json({ message: 'Unauthorized' });
  const { password } = req.body;

  try {
    const user = db.prepare('SELECT password FROM users WHERE id = ?').get(req.session.userId);
    const isMatch = await bcrypt.compare(password, user.password);

    if (!isMatch) {
      return res.status(400).json({ message: 'Incorrect password confirmation' });
    }

    // Atomic deletion (Users and their logs)
    const deleteLogs = db.prepare('DELETE FROM login_logs WHERE user_id = ?');
    const deleteUser = db.prepare('DELETE FROM users WHERE id = ?');

    const transaction = db.transaction((id) => {
      db.prepare('INSERT INTO login_logs (user_id, ip_address, status) VALUES (?, ?, ?)').run(id, req.ip, 'account_deleted');
      deleteLogs.run(id);
      deleteUser.run(id);
    });

    transaction(req.session.userId);

    req.session.destroy();
    res.json({ message: 'Account deleted successfully' });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: 'Error deleting account' });
  }
});

// Fetch Security Audit Logs (Protected)
app.get('/api/audit-logs', (req, res) => {
  if (!req.session.userId) return res.status(401).json({ message: 'Unauthorized' });

  try {
    const logs = db.prepare('SELECT status, ip_address, timestamp FROM login_logs WHERE user_id = ? ORDER BY timestamp DESC LIMIT 5').all(req.session.userId);
    res.json(logs);
  } catch (error) {
    res.status(500).json({ message: 'Error fetching logs' });
  }
});

// Check Auth Status
app.get('/api/auth-status', (req, res) => {
  if (req.session.userId) {
    const user = db.prepare('SELECT two_factor_enabled FROM users WHERE id = ?').get(req.session.userId);
    res.json({ 
      authenticated: true, 
      username: req.session.username,
      twoFactorEnabled: !!user.two_factor_enabled
    });
  } else {
    res.json({ authenticated: false });
  }
});

// Logout Route
app.post('/api/logout', doubleCsrfProtection, (req, res) => {
  req.session.destroy((err) => {
    if (err) return res.status(500).json({ message: 'Logout failed' });
    res.clearCookie('connect.sid');
    res.json({ message: 'Logged out successfully' });
  });
});

// Global Error Handler
app.use((err, req, res, next) => {
  console.error('Server Error:', err);
  res.status(err.status || 500).json({
    message: err.message || 'Internal Server Error'
  });
});

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
