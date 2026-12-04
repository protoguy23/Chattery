/**
 * Chattery — Full-Stack Real-Time Chat Server & Web App (Render-Ready)
 * -------------------------------------------------------------------
 * Features:
 *  - Real User Accounts (Sign Up & Log In with Email, Username, Password + JWT)
 *  - Persistent SQLite Database (Users, Rooms, Messages, Reactions)
 *  - Real-Time Messaging, Rooms, Typing Indicators & Live Presence via Socket.IO
 *  - Single-file architecture: Serves both the REST/WebSocket API and the complete UI
 *
 * Deployment on Render:
 *  1. Create a folder with this `server.js` and a `package.json` containing:
 *     {
 *       "name": "chattery",
 *       "version": "1.0.0",
 *       "main": "server.js",
 *       "scripts": { "start": "node server.js" },
 *       "dependencies": {
 *         "bcryptjs": "^2.4.3",
 *         "express": "^4.19.2",
 *         "jsonwebtoken": "^9.0.2",
 *         "socket.io": "^4.7.5",
 *         "sqlite": "^5.1.1",
 *         "sqlite3": "^5.1.7"
 *       }
 *     }
 *  2. Push to GitHub and create a new "Web Service" on Render.
 *  3. Set Build Command: `npm install` | Start Command: `npm start`
 *  4. (Optional) Add Environment Variable `JWT_SECRET` for production security.
 */

const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const sqlite3 = require('sqlite3');
const { open } = require('sqlite');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: '*' }
});

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'chattery-super-secret-jwt-key-change-in-prod';
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'chattery.db');

app.use(express.json());

let db;

// =========================================================================
// 1. DATABASE INITIALIZATION (SQLite)
// =========================================================================
async function initDatabase() {
  db = await open({
    filename: DB_PATH,
    driver: sqlite3.Database
  });

  await db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      avatar_color TEXT DEFAULT '#6366f1',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS rooms (
      id TEXT PRIMARY KEY,
      name TEXT UNIQUE NOT NULL,
      topic TEXT,
      created_by INTEGER,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      room_id TEXT NOT NULL,
      sender_id INTEGER NOT NULL,
      sender_name TEXT NOT NULL,
      sender_color TEXT NOT NULL,
      text TEXT NOT NULL,
      reactions TEXT DEFAULT '{}',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
  `);

  // Seed default rooms if they don't exist
  const defaultRooms = [
    { id: 'general', name: 'general', topic: 'Welcome to Chattery! Say hello and hang out with everyone.' },
    { id: 'random', name: 'random', topic: 'Off-topic banter, memes, shower thoughts, and daily randomness.' },
    { id: 'tech-talk', name: 'tech-talk', topic: 'Discuss coding, AI, web development, gadgets, and software.' },
    { id: 'gaming', name: 'gaming', topic: 'Find teammates, share clips, and talk about your favorite games.' }
  ];

  for (const room of defaultRooms) {
    await db.run(
      `INSERT OR IGNORE INTO rooms (id, name, topic, created_by) VALUES (?, ?, ?, 0)`,
      [room.id, room.name, room.topic]
    );
  }
}

// =========================================================================
// 2. AUTHENTICATION MIDDLEWARE & REST API ROUTES
// =========================================================================
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Authentication required' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid or expired session token' });
    req.user = user;
    next();
  });
}

// Register a real account
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, email, password, color } = req.body;
    if (!username || !email || !password) {
      return res.status(400).json({ error: 'Username, email, and password are required.' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters long.' });
    }

    const cleanUsername = username.trim().slice(0, 24);
    const cleanEmail = email.trim().toLowerCase();
    const avatarColor = color || '#6366f1';

    const existing = await db.get(
      `SELECT id FROM users WHERE LOWER(username) = LOWER(?) OR email = ?`,
      [cleanUsername, cleanEmail]
    );
    if (existing) {
      return res.status(409).json({ error: 'Username or email is already taken.' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const result = await db.run(
      `INSERT INTO users (username, email, password_hash, avatar_color) VALUES (?, ?, ?, ?)`,
      [cleanUsername, cleanEmail, passwordHash, avatarColor]
    );

    const userPayload = {
      id: result.lastID,
      username: cleanUsername,
      email: cleanEmail,
      color: avatarColor
    };
    const token = jwt.sign(userPayload, JWT_SECRET, { expiresIn: '14d' });

    res.status(201).json({ token, user: userPayload });
  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ error: 'Server error creating account.' });
  }
});

// Log in to an existing account
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }

    const user = await db.get(`SELECT * FROM users WHERE email = ?`, [email.trim().toLowerCase()]);
    if (!user) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const validPassword = await bcrypt.compare(password, user.password_hash);
    if (!validPassword) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const userPayload = {
      id: user.id,
      username: user.username,
      email: user.email,
      color: user.avatar_color
    };
    const token = jwt.sign(userPayload, JWT_SECRET, { expiresIn: '14d' });

    res.json({ token, user: userPayload });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Server error signing in.' });
  }
});

// Verify current session
app.get('/api/auth/me', authenticateToken, async (req, res) => {
  try {
    const user = await db.get(`SELECT id, username, email, avatar_color as color FROM users WHERE id = ?`, [req.user.id]);
    if (!user) return res.status(404).json({ error: 'User not found' });
    res.json({ user });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load profile' });
  }
});

// Update user profile (username & avatar color)
app.put('/api/auth/profile', authenticateToken, async (req, res) => {
  try {
    const { username, color } = req.body;
    const cleanUsername = (username || '').trim().slice(0, 24);
    if (!cleanUsername) return res.status(400).json({ error: 'Display name is required' });

    const conflict = await db.get(
      `SELECT id FROM users WHERE LOWER(username) = LOWER(?) AND id != ?`,
      [cleanUsername, req.user.id]
    );
    if (conflict) return res.status(409).json({ error: 'Username is already taken by another user.' });

    await db.run(
      `UPDATE users SET username = ?, avatar_color = ? WHERE id = ?`,
      [cleanUsername, color || '#6366f1', req.user.id]
    );

    const updatedUser = {
      id: req.user.id,
      username: cleanUsername,
      email: req.user.email,
      color: color || '#6366f1'
    };
    const token = jwt.sign(updatedUser, JWT_SECRET, { expiresIn: '14d' });

    res.json({ token, user: updatedUser });
  } catch (err) {
    console.error('Profile update error:', err);
    res.status(500).json({ error: 'Failed to update profile' });
  }
});

// Get all rooms
app.get('/api/rooms', authenticateToken, async (req, res) => {
  try {
    const rooms = await db.all(`SELECT * FROM rooms ORDER BY created_at ASC`);
    res.json({ rooms });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch rooms' });
  }
});

// Create a new room
app.post('/api/rooms', authenticateToken, async (req, res) => {
  try {
    const rawName = (req.body.name || '').trim().toLowerCase().replace(/[^a-z0-9-_]/g, '-').replace(/-+/g, '-');
    const topic = (req.body.topic || '').trim().slice(0, 80);
    if (!rawName) return res.status(400).json({ error: 'Valid room name is required' });

    const existing = await db.get(`SELECT * FROM rooms WHERE id = ?`, [rawName]);
    if (existing) {
      return res.status(200).json({ room: existing, alreadyExisted: true });
    }

    await db.run(
      `INSERT INTO rooms (id, name, topic, created_by) VALUES (?, ?, ?, ?)`,
      [rawName, rawName, topic || `Welcome to #${rawName}!`, req.user.id]
    );

    const newRoom = await db.get(`SELECT * FROM rooms WHERE id = ?`, [rawName]);
    io.emit('room:created', newRoom);
    res.status(201).json({ room: newRoom });
  } catch (err) {
    console.error('Create room error:', err);
    res.status(500).json({ error: 'Failed to create room' });
  }
});

// Get message history for a room
app.get('/api/rooms/:roomId/messages', authenticateToken, async (req, res) => {
  try {
    const rows = await db.all(
      `SELECT * FROM messages WHERE room_id = ? ORDER BY id ASC LIMIT 200`,
      [req.params.roomId]
    );
    const messages = rows.map(r => ({
      ...r,
      reactions: JSON.parse(r.reactions || '{}')
    }));
    res.json({ messages });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load messages' });
  }
});

// =========================================================================
// 3. REAL-TIME SOCKET.IO ENGINE (Chat, Rooms, Presence, Typing, Reactions)
// =========================================================================
const onlineUsers = new Map(); // socket.id -> { id, username, color, roomId, isTyping }

function broadcastRoomPresence(roomId) {
  if (!roomId) return;
  const membersMap = new Map();
  for (const user of onlineUsers.values()) {
    if (user.roomId === roomId) {
      membersMap.set(user.id, {
        id: user.id,
        username: user.username,
        color: user.color,
        isTyping: user.isTyping
      });
    }
  }
  io.to(roomId).emit('presence:update', Array.from(membersMap.values()));
}

io.use((socket, next) => {
  const token = socket.handshake.auth?.token;
  if (!token) return next(new Error('Authentication required'));
  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) return next(new Error('Invalid token'));
    socket.user = decoded;
    next();
  });
});

io.on('connection', (socket) => {
  onlineUsers.set(socket.id, {
    id: socket.user.id,
    username: socket.user.username,
    color: socket.user.color,
    roomId: null,
    isTyping: false
  });

  // Join a chat room
  socket.on('room:join', (roomId) => {
    const current = onlineUsers.get(socket.id);
    if (!current) return;

    if (current.roomId) {
      socket.leave(current.roomId);
      const oldRoom = current.roomId;
      current.roomId = roomId;
      current.isTyping = false;
      broadcastRoomPresence(oldRoom);
    } else {
      current.roomId = roomId;
    }

    socket.join(roomId);
    broadcastRoomPresence(roomId);
  });

  // Send a new message
  socket.on('message:send', async ({ roomId, text }) => {
    try {
      const current = onlineUsers.get(socket.id);
      if (!current || !text || !text.trim()) return;
      const cleanText = text.trim().slice(0, 1000);

      const result = await db.run(
        `INSERT INTO messages (room_id, sender_id, sender_name, sender_color, text, reactions) VALUES (?, ?, ?, ?, ?, '{}')`,
        [roomId, current.id, current.username, current.color, cleanText]
      );

      const savedMsg = await db.get(`SELECT * FROM messages WHERE id = ?`, [result.lastID]);
      savedMsg.reactions = {};
      current.isTyping = false;
      broadcastRoomPresence(roomId);

      io.to(roomId).emit('message:new', savedMsg);
    } catch (err) {
      console.error('Socket message:send error:', err);
    }
  });

  // Toggle emoji reaction
  socket.on('message:react', async ({ msgId, emoji }) => {
    try {
      const current = onlineUsers.get(socket.id);
      if (!current) return;

      const msg = await db.get(`SELECT * FROM messages WHERE id = ?`, [msgId]);
      if (!msg) return;

      const reactions = JSON.parse(msg.reactions || '{}');
      const list = Array.isArray(reactions[emoji]) ? reactions[emoji] : [];
      if (list.includes(current.id)) {
        reactions[emoji] = list.filter(uid => uid !== current.id);
      } else {
        reactions[emoji] = [...list, current.id];
      }

      await db.run(`UPDATE messages SET reactions = ? WHERE id = ?`, [JSON.stringify(reactions), msgId]);
      io.to(msg.room_id).emit('message:updated', { id: msg.id, reactions });
    } catch (err) {
      console.error('Socket message:react error:', err);
    }
  });

  // Delete own message
  socket.on('message:delete', async ({ msgId }) => {
    try {
      const current = onlineUsers.get(socket.id);
      if (!current) return;

      const msg = await db.get(`SELECT * FROM messages WHERE id = ?`, [msgId]);
      if (!msg || msg.sender_id !== current.id) return;

      await db.run(`DELETE FROM messages WHERE id = ?`, [msgId]);
      io.to(msg.room_id).emit('message:deleted', { id: msg.id });
    } catch (err) {
      console.error('Socket message:delete error:', err);
    }
  });

  // Typing status
  socket.on('typing:update', ({ roomId, isTyping }) => {
    const current = onlineUsers.get(socket.id);
    if (!current || current.roomId !== roomId) return;
    current.isTyping = Boolean(isTyping);
    broadcastRoomPresence(roomId);
  });

  // Profile updated live
  socket.on('profile:sync', ({ username, color }) => {
    const current = onlineUsers.get(socket.id);
    if (!current) return;
    current.username = username;
    current.color = color;
    if (current.roomId) broadcastRoomPresence(current.roomId);
  });

  // Disconnect cleanup
  socket.on('disconnect', () => {
    const current = onlineUsers.get(socket.id);
    const oldRoom = current?.roomId;
    onlineUsers.delete(socket.id);
    if (oldRoom) broadcastRoomPresence(oldRoom);
  });
});

// =========================================================================
// 4. SERVE FRONTEND SINGLE-PAGE APPLICATION
// =========================================================================
const HTML_APP = `<!DOCTYPE html>
<html lang="en" class="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Chattery — Real-Time Chat & Accounts</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <script src="/socket.io/socket.io.js"></script>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet" />
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css" />
  <script>
    tailwind.config = {
      darkMode: 'class',
      theme: { extend: { fontFamily: { sans: ['Inter', 'sans-serif'] } } }
    };
  </script>
  <style>
    ::-webkit-scrollbar { width: 6px; height: 6px; }
    ::-webkit-scrollbar-track { background: transparent; }
    ::-webkit-scrollbar-thumb { background: rgba(156, 163, 175, 0.35); border-radius: 9999px; }
    ::-webkit-scrollbar-thumb:hover { background: rgba(156, 163, 175, 0.6); }
    @keyframes fadeSlideUp {
      from { opacity: 0; transform: translateY(6px); }
      to { opacity: 1; transform: translateY(0); }
    }
    .msg-enter { animation: fadeSlideUp 0.18s ease-out forwards; }
  </style>
</head>
<body class="bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100 font-sans antialiased h-screen overflow-hidden">

  <!-- Toast Container -->
  <div id="toast-container" class="fixed top-4 right-4 z-50 flex flex-col gap-2 pointer-events-none"></div>

  <!-- REAL ACCOUNT AUTH SCREEN (Login / Sign Up) -->
  <div id="auth-screen" class="fixed inset-0 z-40 bg-slate-100 dark:bg-slate-950 flex items-center justify-center p-4 overflow-y-auto">
    <div class="w-full max-w-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-3xl p-7 shadow-2xl">
      <div class="flex flex-col items-center text-center mb-6">
        <div class="w-14 h-14 rounded-2xl bg-gradient-to-br from-indigo-500 to-purple-600 flex items-center justify-center text-white text-2xl shadow-lg shadow-indigo-500/30 mb-3">
          <i class="fa-solid fa-comments"></i>
        </div>
        <h1 class="text-2xl font-bold tracking-tight">Welcome to Chattery</h1>
        <p class="text-xs text-slate-500 dark:text-slate-400 mt-1">Real accounts. Real-time rooms. Powered by Render.</p>
      </div>

      <!-- Auth Tabs -->
      <div class="grid grid-cols-2 p-1 rounded-xl bg-slate-100 dark:bg-slate-800 mb-5">
        <button type="button" id="tab-login" class="py-2 rounded-lg text-xs font-semibold bg-white dark:bg-slate-900 text-indigo-600 dark:text-indigo-400 shadow-xs transition cursor-pointer">
          Log In
        </button>
        <button type="button" id="tab-register" class="py-2 rounded-lg text-xs font-semibold text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200 transition cursor-pointer">
          Create Account
        </button>
      </div>

      <div id="auth-error" class="hidden mb-4 p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-500 text-xs font-medium"></div>

      <!-- Login Form -->
      <form id="login-form" class="space-y-4">
        <div>
          <label class="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">Email Address</label>
          <input id="login-email" type="email" required placeholder="you@example.com"
            class="w-full px-3.5 py-2.5 rounded-xl bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 focus:outline-none focus:ring-2 focus:ring-indigo-500 text-sm" />
        </div>
        <div>
          <label class="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">Password</label>
          <input id="login-password" type="password" required placeholder="••••••••"
            class="w-full px-3.5 py-2.5 rounded-xl bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 focus:outline-none focus:ring-2 focus:ring-indigo-500 text-sm" />
        </div>
        <button type="submit" id="login-submit-btn" class="w-full py-3 px-4 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white font-semibold text-sm shadow-lg shadow-indigo-600/25 transition cursor-pointer">
          Sign In to Chattery
        </button>
      </form>

      <!-- Register Form -->
      <form id="register-form" class="hidden space-y-4">
        <div>
          <label class="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">Username</label>
          <input id="reg-username" type="text" maxlength="24" required placeholder="AlexRivera"
            class="w-full px-3.5 py-2.5 rounded-xl bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 focus:outline-none focus:ring-2 focus:ring-indigo-500 text-sm" />
        </div>
        <div>
          <label class="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">Email Address</label>
          <input id="reg-email" type="email" required placeholder="you@example.com"
            class="w-full px-3.5 py-2.5 rounded-xl bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 focus:outline-none focus:ring-2 focus:ring-indigo-500 text-sm" />
        </div>
        <div>
          <label class="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">Password (min 6 chars)</label>
          <input id="reg-password" type="password" minlength="6" required placeholder="Create a strong password"
            class="w-full px-3.5 py-2.5 rounded-xl bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 focus:outline-none focus:ring-2 focus:ring-indigo-500 text-sm" />
        </div>
        <div>
          <label class="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">Pick Avatar Color</label>
          <div id="reg-color-grid" class="grid grid-cols-6 gap-2"></div>
        </div>
        <button type="submit" id="reg-submit-btn" class="w-full py-3 px-4 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white font-semibold text-sm shadow-lg shadow-indigo-600/25 transition cursor-pointer">
          Create Real Account
        </button>
      </form>
    </div>
  </div>

  <!-- Edit Profile Modal -->
  <div id="profile-modal" class="hidden fixed inset-0 z-40 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4">
    <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl max-w-md w-full p-6 shadow-2xl">
      <div class="flex items-center justify-between mb-4">
        <h2 class="text-lg font-bold">Account Settings</h2>
        <button id="close-profile-modal" class="p-2 rounded-lg text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800">
          <i class="fa-solid fa-xmark"></i>
        </button>
      </div>
      <form id="profile-form" class="space-y-4">
        <div>
          <label class="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">Username</label>
          <input id="profile-name-input" type="text" maxlength="24" required
            class="w-full px-3.5 py-2.5 rounded-xl bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 focus:outline-none focus:ring-2 focus:ring-indigo-500 text-sm" />
        </div>
        <div>
          <label class="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">Avatar Color</label>
          <div id="color-picker-grid" class="grid grid-cols-6 gap-2"></div>
        </div>
        <button type="submit" class="w-full py-2.5 px-4 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white font-semibold text-sm transition cursor-pointer">
          Save Changes
        </button>
      </form>
    </div>
  </div>

  <!-- Create Room Modal -->
  <div id="create-room-modal" class="hidden fixed inset-0 z-40 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4">
    <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl max-w-md w-full p-6 shadow-2xl">
      <div class="flex items-center justify-between mb-4">
        <h2 class="text-lg font-bold">Create a New Room</h2>
        <button id="close-room-modal" class="p-2 rounded-lg text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800">
          <i class="fa-solid fa-xmark"></i>
        </button>
      </div>
      <form id="create-room-form" class="space-y-4">
        <div>
          <label class="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">Room Name</label>
          <div class="relative">
            <span class="absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400 font-bold">#</span>
            <input id="new-room-name" type="text" maxlength="25" required placeholder="design-club"
              class="w-full pl-8 pr-3.5 py-2.5 rounded-xl bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 focus:outline-none focus:ring-2 focus:ring-indigo-500 text-sm" />
          </div>
        </div>
        <div>
          <label class="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">Topic (Optional)</label>
          <input id="new-room-topic" type="text" maxlength="80" placeholder="What is this room about?"
            class="w-full px-3.5 py-2.5 rounded-xl bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 focus:outline-none focus:ring-2 focus:ring-indigo-500 text-sm" />
        </div>
        <div class="flex justify-end gap-2 pt-2">
          <button type="button" id="cancel-room-btn" class="px-4 py-2 rounded-xl text-sm text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800">Cancel</button>
          <button type="submit" class="px-5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-semibold cursor-pointer">Create Room</button>
        </div>
      </form>
    </div>
  </div>

  <!-- Main Chat Application Shell -->
  <div id="app-shell" class="hidden flex h-screen w-full overflow-hidden relative">
    <div id="sidebar-backdrop" class="hidden fixed inset-0 z-20 bg-slate-950/60 lg:hidden"></div>

    <!-- Left Sidebar -->
    <aside id="sidebar" class="fixed lg:static inset-y-0 left-0 z-30 w-72 bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 flex flex-col transform -translate-x-full lg:translate-x-0 transition-transform duration-200">
      <div class="h-16 px-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between shrink-0">
        <div class="flex items-center gap-2.5">
          <div class="w-9 h-9 rounded-xl bg-gradient-to-br from-indigo-500 to-purple-600 flex items-center justify-center text-white shadow-md">
            <i class="fa-solid fa-comments"></i>
          </div>
          <div>
            <h1 class="font-bold text-base leading-none">Chattery</h1>
            <span class="text-[11px] text-emerald-500 font-medium flex items-center gap-1 mt-0.5">
              <span class="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse"></span> Connected
            </span>
          </div>
        </div>
        <div class="flex items-center gap-1">
          <button id="theme-toggle" class="p-2 rounded-xl text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer">
            <i id="theme-icon" class="fa-solid fa-sun text-sm"></i>
          </button>
          <button id="close-sidebar-btn" class="lg:hidden p-2 rounded-xl text-slate-500">
            <i class="fa-solid fa-xmark"></i>
          </button>
        </div>
      </div>

      <div class="flex-1 overflow-y-auto px-3 py-4 space-y-6">
        <div>
          <div class="px-2 mb-2 flex items-center justify-between">
            <span class="text-xs font-bold uppercase tracking-wider text-slate-400">Rooms</span>
            <button id="open-create-room-btn" class="w-6 h-6 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-indigo-600 hover:text-white flex items-center justify-center transition cursor-pointer">
              <i class="fa-solid fa-plus text-xs"></i>
            </button>
          </div>
          <ul id="rooms-list" class="space-y-1"></ul>
        </div>

        <div>
          <div class="px-2 mb-2 flex items-center justify-between">
            <span class="text-xs font-bold uppercase tracking-wider text-slate-400">Online in Room</span>
            <span id="online-count-badge" class="text-[11px] font-semibold px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-500">0</span>
          </div>
          <ul id="active-users-list" class="space-y-1.5 px-1"></ul>
        </div>
      </div>

      <!-- Logged-in Account Footer -->
      <div class="p-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-900/90 shrink-0">
        <div class="flex items-center justify-between gap-2 p-2 rounded-xl bg-white dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-700/80">
          <div class="flex items-center gap-2.5 min-w-0">
            <div id="current-user-avatar" class="w-9 h-9 rounded-xl bg-indigo-600 text-white font-bold text-sm flex items-center justify-center shrink-0 relative">
              <span id="current-user-initials">?</span>
              <span class="absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 rounded-full bg-emerald-500 ring-2 ring-white dark:ring-slate-800"></span>
            </div>
            <div class="min-w-0">
              <p id="current-user-name" class="text-sm font-semibold truncate">User</p>
              <p id="current-user-email" class="text-[10px] text-slate-400 truncate">email@example.com</p>
            </div>
          </div>
          <div class="flex items-center gap-1 shrink-0">
            <button id="edit-profile-btn" title="Account Settings" class="p-2 rounded-lg text-slate-500 hover:text-indigo-500 hover:bg-slate-100 dark:hover:bg-slate-700 cursor-pointer">
              <i class="fa-solid fa-sliders text-xs"></i>
            </button>
            <button id="signout-btn" title="Sign Out" class="p-2 rounded-lg text-slate-500 hover:text-rose-500 hover:bg-slate-100 dark:hover:bg-slate-700 cursor-pointer">
              <i class="fa-solid fa-arrow-right-from-bracket text-xs"></i>
            </button>
          </div>
        </div>
      </div>
    </aside>

    <!-- Main Chat Feed -->
    <main class="flex-1 flex flex-col min-w-0 bg-slate-50 dark:bg-slate-950 relative">
      <header class="h-16 px-4 sm:px-6 border-b border-slate-200 dark:border-slate-800 bg-white/80 dark:bg-slate-900/80 backdrop-blur-md flex items-center justify-between gap-4 shrink-0">
        <div class="flex items-center gap-3 min-w-0">
          <button id="open-sidebar-btn" class="lg:hidden p-2 -ml-2 rounded-xl text-slate-600 dark:text-slate-300">
            <i class="fa-solid fa-bars text-lg"></i>
          </button>
          <div class="w-9 h-9 rounded-xl bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 flex items-center justify-center shrink-0 font-bold">
            <i class="fa-solid fa-hashtag"></i>
          </div>
          <div class="min-w-0">
            <div class="flex items-center gap-2">
              <h2 id="active-room-title" class="font-bold text-base sm:text-lg truncate">general</h2>
              <span id="room-msg-count" class="hidden sm:inline-flex text-[11px] font-medium px-2 py-0.5 rounded-full bg-slate-100 dark:bg-slate-800 text-slate-500">0 messages</span>
            </div>
            <p id="active-room-topic" class="text-xs text-slate-500 dark:text-slate-400 truncate">Welcome to Chattery!</p>
          </div>
        </div>
      </header>

      <div id="messages-container" class="flex-1 overflow-y-auto px-4 sm:px-6 py-5 space-y-1 scroll-smooth"></div>

      <div id="typing-indicator" class="h-6 px-6 flex items-center text-xs text-slate-500 dark:text-slate-400 italic shrink-0"></div>

      <div class="px-4 sm:px-6 pb-4 pt-1 shrink-0">
        <div class="relative bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl shadow-sm focus-within:ring-2 focus-within:ring-indigo-500/50 transition">
          <div id="composer-emoji-popover" class="hidden absolute bottom-full mb-2 left-2 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-2xl p-2.5 shadow-xl z-20 w-64">
            <div id="composer-emoji-grid" class="grid grid-cols-7 gap-1 text-lg"></div>
          </div>
          <div class="flex items-end gap-2 p-2">
            <button type="button" id="toggle-emoji-btn" class="p-2.5 rounded-xl text-slate-400 hover:text-amber-500 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0 cursor-pointer">
              <i class="fa-regular fa-face-smile text-lg"></i>
            </button>
            <textarea id="message-input" rows="1" maxlength="1000" placeholder="Message #general..."
              class="w-full max-h-32 py-2.5 px-1 bg-transparent text-sm text-slate-900 dark:text-slate-100 placeholder-slate-400 focus:outline-none resize-none leading-relaxed"></textarea>
            <button type="button" id="send-message-btn" class="p-2.5 px-4 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white font-semibold text-sm flex items-center gap-1.5 shrink-0 cursor-pointer">
              <span class="hidden sm:inline">Send</span>
              <i class="fa-solid fa-paper-plane text-xs"></i>
            </button>
          </div>
        </div>
      </div>
    </main>
  </div>

  <script>
    const AVATAR_COLORS = ['#6366f1','#8b5cf6','#ec4899','#f43f5e','#f97316','#eab308','#10b981','#06b6d4','#3b82f6','#14b8a6','#84cc16','#64748b'];
    const QUICK_EMOJIS = ['😀','😂','🔥','❤️','👍','🎉','🚀','🤔','👀','🙌','💯','✨','😎','🥳','😢','👏','💡','⚡','🎮','☕','🌟'];
    const REACTION_EMOJIS = ['👍', '❤️', '😂', '🔥', '🎉'];

    let state = {
      token: sessionStorage.getItem('chattery_token') || null,
      user: null,
      socket: null,
      rooms: [],
      activeRoomId: 'general',
      messages: [],
      presence: [],
      typingTimeout: null,
      isTyping: false
    };

    const els = {
      authScreen: document.getElementById('auth-screen'),
      appShell: document.getElementById('app-shell'),
      tabLogin: document.getElementById('tab-login'),
      tabRegister: document.getElementById('tab-register'),
      authError: document.getElementById('auth-error'),
      loginForm: document.getElementById('login-form'),
      registerForm: document.getElementById('register-form'),
      regColorGrid: document.getElementById('reg-color-grid'),
      roomsList: document.getElementById('rooms-list'),
      activeUsersList: document.getElementById('active-users-list'),
      onlineCountBadge: document.getElementById('online-count-badge'),
      messagesContainer: document.getElementById('messages-container'),
      typingIndicator: document.getElementById('typing-indicator'),
      messageInput: document.getElementById('message-input'),
      sendMessageBtn: document.getElementById('send-message-btn'),
      activeRoomTitle: document.getElementById('active-room-title'),
      activeRoomTopic: document.getElementById('active-room-topic'),
      roomMsgCount: document.getElementById('room-msg-count'),
      currentUserAvatar: document.getElementById('current-user-avatar'),
      currentUserInitials: document.getElementById('current-user-initials'),
      currentUserName: document.getElementById('current-user-name'),
      currentUserEmail: document.getElementById('current-user-email')
    };

    function escapeHTML(str) {
      if (!str) return '';
      return String(str).replace(/[&<>"']/g, m => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[m]));
    }

    function getInitials(name) {
      if (!name) return '?';
      const parts = name.trim().split(/\\s+/);
      return parts.length === 1 ? parts[0].slice(0, 2).toUpperCase() : (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
    }

    function formatTime(isoStr) {
      if (!isoStr) return '';
      const d = new Date(isoStr.endsWith('Z') ? isoStr : isoStr + 'Z');
      return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    }

    function showToast(msg, isError = false) {
      const div = document.createElement('div');
      div.className = \`pointer-events-auto px-4 py-2.5 rounded-xl text-xs font-medium text-white shadow-lg \${isError ? 'bg-rose-600' : 'bg-slate-800 border border-slate-700'}\`;
      div.textContent = msg;
      document.getElementById('toast-container').appendChild(div);
      setTimeout(() => div.remove(), 3000);
    }

    // Color Pickers
    let selectedRegColor = AVATAR_COLORS[0];
    let selectedEditColor = AVATAR_COLORS[0];

    function buildColorGrid(container, currentVal, onSelect) {
      container.innerHTML = '';
      AVATAR_COLORS.forEach(c => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.style.backgroundColor = c;
        btn.className = \`w-8 h-8 rounded-xl flex items-center justify-center text-white cursor-pointer \${currentVal === c ? 'ring-2 ring-offset-2 ring-indigo-500 dark:ring-offset-slate-900' : 'opacity-80'}\`;
        if (currentVal === c) btn.innerHTML = '<i class="fa-solid fa-check text-xs"></i>';
        btn.onclick = () => onSelect(c);
        container.appendChild(btn);
      });
    }

    buildColorGrid(els.regColorGrid, selectedRegColor, c => {
      selectedRegColor = c;
      buildColorGrid(els.regColorGrid, selectedRegColor, arguments.callee);
    });

    // Auth Tabs
    els.tabLogin.onclick = () => {
      els.loginForm.classList.remove('hidden');
      els.registerForm.classList.add('hidden');
      els.authError.classList.add('hidden');
      els.tabLogin.className = 'py-2 rounded-lg text-xs font-semibold bg-white dark:bg-slate-900 text-indigo-600 dark:text-indigo-400 shadow-xs cursor-pointer';
      els.tabRegister.className = 'py-2 rounded-lg text-xs font-semibold text-slate-500 cursor-pointer';
    };

    els.tabRegister.onclick = () => {
      els.registerForm.classList.remove('hidden');
      els.loginForm.classList.add('hidden');
      els.authError.classList.add('hidden');
      els.tabRegister.className = 'py-2 rounded-lg text-xs font-semibold bg-white dark:bg-slate-900 text-indigo-600 dark:text-indigo-400 shadow-xs cursor-pointer';
      els.tabLogin.className = 'py-2 rounded-lg text-xs font-semibold text-slate-500 cursor-pointer';
    };

    // Auth Submissions
    els.loginForm.onsubmit = async (e) => {
      e.preventDefault();
      els.authError.classList.add('hidden');
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: document.getElementById('login-email').value,
          password: document.getElementById('login-password').value
        })
      });
      const data = await res.json();
      if (!res.ok) {
        els.authError.textContent = data.error;
        els.authError.classList.remove('hidden');
        return;
      }
      completeAuth(data.token, data.user);
    };

    els.registerForm.onsubmit = async (e) => {
      e.preventDefault();
      els.authError.classList.add('hidden');
      const res = await fetch('/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: document.getElementById('reg-username').value,
          email: document.getElementById('reg-email').value,
          password: document.getElementById('reg-password').value,
          color: selectedRegColor
        })
      });
      const data = await res.json();
      if (!res.ok) {
        els.authError.textContent = data.error;
        els.authError.classList.remove('hidden');
        return;
      }
      completeAuth(data.token, data.user);
    };

    async function completeAuth(token, user) {
      state.token = token;
      state.user = user;
      sessionStorage.setItem('chattery_token', token);
      els.authScreen.classList.add('hidden');
      els.appShell.classList.remove('hidden');
      renderProfileFooter();
      connectSocket();
      await loadRooms();
      await switchRoom('general');
    }

    function renderProfileFooter() {
      els.currentUserName.textContent = state.user.username;
      els.currentUserEmail.textContent = state.user.email;
      els.currentUserAvatar.style.backgroundColor = state.user.color;
      els.currentUserInitials.textContent = getInitials(state.user.username);
    }

    function connectSocket() {
      if (state.socket) state.socket.disconnect();
      state.socket = io({ auth: { token: state.token } });

      state.socket.on('room:created', (room) => {
        if (!state.rooms.find(r => r.id === room.id)) {
          state.rooms.push(room);
          renderRooms();
        }
      });

      state.socket.on('message:new', (msg) => {
        if (msg.room_id === state.activeRoomId) {
          state.messages.push(msg);
          renderMessages();
          els.messagesContainer.scrollTop = els.messagesContainer.scrollHeight;
        }
      });

      state.socket.on('message:updated', ({ id, reactions }) => {
        const target = state.messages.find(m => m.id === id);
        if (target) {
          target.reactions = reactions;
          renderMessages();
        }
      });

      state.socket.on('message:deleted', ({ id }) => {
        state.messages = state.messages.filter(m => m.id !== id);
        renderMessages();
      });

      state.socket.on('presence:update', (members) => {
        state.presence = members;
        els.onlineCountBadge.textContent = members.length;
        els.activeUsersList.innerHTML = members.map(m => \`
          <li class="flex items-center gap-2.5 px-2 py-1.5 rounded-xl text-xs font-medium text-slate-700 dark:text-slate-300">
            <div class="relative w-7 h-7 rounded-lg text-white font-bold text-[11px] flex items-center justify-center shrink-0" style="background-color: \${escapeHTML(m.color)}">
              \${getInitials(m.username)}
              <span class="absolute -bottom-0.5 -right-0.5 w-2 h-2 rounded-full bg-emerald-500 ring-2 ring-white dark:ring-slate-900"></span>
            </div>
            <span class="truncate flex-1">\${escapeHTML(m.username)}</span>
          </li>
        \`).join('');

        const typers = members.filter(m => m.id !== state.user.id && m.isTyping);
        els.typingIndicator.textContent = typers.length
          ? \`\${typers.map(t => t.username).join(', ')} \${typers.length === 1 ? 'is' : 'are'} typing...\`
          : '';
      });
    }

    async function loadRooms() {
      const res = await fetch('/api/rooms', { headers: { Authorization: \`Bearer \${state.token}\` } });
      const data = await res.json();
      state.rooms = data.rooms || [];
      renderRooms();
    }

    function renderRooms() {
      els.roomsList.innerHTML = state.rooms.map(r => \`
        <li>
          <button onclick="switchRoom('\${escapeHTML(r.id)}')"
            class="w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-sm font-medium transition cursor-pointer \${
              r.id === state.activeRoomId
                ? 'bg-indigo-600 text-white shadow-sm'
                : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
            }">
            <i class="fa-solid fa-hashtag text-xs opacity-70"></i>
            <span class="truncate">\${escapeHTML(r.name)}</span>
          </button>
        </li>
      \`).join('');
    }

    window.switchRoom = async (roomId) => {
      state.activeRoomId = roomId;
      renderRooms();
      const room = state.rooms.find(r => r.id === roomId);
      els.activeRoomTitle.textContent = room ? room.name : roomId;
      els.activeRoomTopic.textContent = room ? room.topic : '';
      els.messageInput.placeholder = \`Message #\${room ? room.name : roomId}...\`;

      state.socket.emit('room:join', roomId);

      const res = await fetch(\`/api/rooms/\${encodeURIComponent(roomId)}/messages\`, {
        headers: { Authorization: \`Bearer \${state.token}\` }
      });
      const data = await res.json();
      state.messages = data.messages || [];
      renderMessages();
      els.messagesContainer.scrollTop = els.messagesContainer.scrollHeight;
    };

    function renderMessages() {
      els.roomMsgCount.textContent = \`\${state.messages.length} message\${state.messages.length === 1 ? '' : 's'}\`;
      els.messagesContainer.innerHTML = state.messages.map(msg => {
        const isMe = msg.sender_id === state.user.id;
        const reactionsHTML = Object.entries(msg.reactions || {})
          .filter(([, users]) => users.length > 0)
          .map(([emoji, users]) => \`
            <button onclick="reactMsg(\${msg.id}, '\${emoji}')"
              class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs border cursor-pointer \${
                users.includes(state.user.id)
                  ? 'bg-indigo-500/15 border-indigo-500/50 text-indigo-500 font-semibold'
                  : 'bg-slate-100 dark:bg-slate-800 border-slate-200 dark:border-slate-700'
              }">
              <span>\${emoji}</span><span>\${users.length}</span>
            </button>
          \`).join('');

        return \`
          <div class="group relative flex items-start gap-3 px-2 py-1.5 rounded-xl hover:bg-slate-200/40 dark:hover:bg-slate-900/60 msg-enter">
            <div class="w-9 h-9 rounded-xl text-white font-bold text-xs flex items-center justify-center shrink-0" style="background-color: \${escapeHTML(msg.sender_color)}">
              \${getInitials(msg.sender_name)}
            </div>
            <div class="flex-1 min-w-0">
              <div class="flex items-baseline gap-2 mb-0.5">
                <span class="font-semibold text-sm \${isMe ? 'text-indigo-500' : ''}">\${escapeHTML(msg.sender_name)}</span>
                <span class="text-[11px] text-slate-400">\${formatTime(msg.created_at)}</span>
              </div>
              <div class="text-sm whitespace-pre-wrap break-words">\${escapeHTML(msg.text)}</div>
              \${reactionsHTML ? \`<div class="flex flex-wrap gap-1.5 mt-1.5">\${reactionsHTML}</div>\` : ''}
            </div>
            <div class="opacity-0 group-hover:opacity-100 absolute -top-3 right-2 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-xl shadow-md px-1.5 py-0.5 flex items-center gap-0.5 transition">
              \${REACTION_EMOJIS.map(e => \`<button onclick="reactMsg(\${msg.id}, '\${e}')" class="p-1 hover:bg-slate-100 dark:hover:bg-slate-700 rounded-lg text-sm cursor-pointer">\${e}</button>\`).join('')}
              \${isMe ? \`<button onclick="deleteMsg(\${msg.id})" class="p-1.5 text-slate-400 hover:text-rose-500 text-xs cursor-pointer"><i class="fa-solid fa-trash-can"></i></button>\` : ''}
            </div>
          </div>
        \`;
      }).join('');
    }

    window.reactMsg = (msgId, emoji) => state.socket.emit('message:react', { msgId, emoji });
    window.deleteMsg = (msgId) => state.socket.emit('message:delete', { msgId });

    function sendMessage() {
      const text = els.messageInput.value.trim();
      if (!text) return;
      state.socket.emit('message:send', { roomId: state.activeRoomId, text });
      els.messageInput.value = '';
      els.messageInput.style.height = 'auto';
      state.isTyping = false;
    }

    els.sendMessageBtn.onclick = sendMessage;
    els.messageInput.onkeydown = (e) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        sendMessage();
      }
    };

    els.messageInput.oninput = () => {
      els.messageInput.style.height = 'auto';
      els.messageInput.style.height = Math.min(els.messageInput.scrollHeight, 128) + 'px';
      if (!state.isTyping && els.messageInput.value.trim()) {
        state.isTyping = true;
        state.socket.emit('typing:update', { roomId: state.activeRoomId, isTyping: true });
      }
      clearTimeout(state.typingTimeout);
      state.typingTimeout = setTimeout(() => {
        state.isTyping = false;
        state.socket.emit('typing:update', { roomId: state.activeRoomId, isTyping: false });
      }, 2000);
    };

    // Quick Emojis
    QUICK_EMOJIS.forEach(emoji => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.textContent = emoji;
      btn.className = 'p-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-700 cursor-pointer';
      btn.onclick = () => {
        els.messageInput.value += emoji;
        els.messageInput.focus();
        document.getElementById('composer-emoji-popover').classList.add('hidden');
      };
      document.getElementById('composer-emoji-grid').appendChild(btn);
    });
    document.getElementById('toggle-emoji-btn').onclick = () => {
      document.getElementById('composer-emoji-popover').classList.toggle('hidden');
    };

    // Create Room Modal
    document.getElementById('open-create-room-btn').onclick = () => document.getElementById('create-room-modal').classList.remove('hidden');
    document.getElementById('close-room-modal').onclick = () => document.getElementById('create-room-modal').classList.add('hidden');
    document.getElementById('cancel-room-btn').onclick = () => document.getElementById('create-room-modal').classList.add('hidden');
    document.getElementById('create-room-form').onsubmit = async (e) => {
      e.preventDefault();
      const res = await fetch('/api/rooms', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: \`Bearer \${state.token}\` },
        body: JSON.stringify({
          name: document.getElementById('new-room-name').value,
          topic: document.getElementById('new-room-topic').value
        })
      });
      const data = await res.json();
      document.getElementById('create-room-modal').classList.add('hidden');
      if (res.ok && data.room) {
        if (!state.rooms.find(r => r.id === data.room.id)) state.rooms.push(data.room);
        switchRoom(data.room.id);
      }
    };

    // Edit Profile Modal
    document.getElementById('edit-profile-btn').onclick = () => {
      document.getElementById('profile-name-input').value = state.user.username;
      selectedEditColor = state.user.color;
      buildColorGrid(document.getElementById('color-picker-grid'), selectedEditColor, c => {
        selectedEditColor = c;
        buildColorGrid(document.getElementById('color-picker-grid'), selectedEditColor, arguments.callee);
      });
      document.getElementById('profile-modal').classList.remove('hidden');
    };
    document.getElementById('close-profile-modal').onclick = () => document.getElementById('profile-modal').classList.add('hidden');
    document.getElementById('profile-form').onsubmit = async (e) => {
      e.preventDefault();
      const res = await fetch('/api/auth/profile', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', Authorization: \`Bearer \${state.token}\` },
        body: JSON.stringify({
          username: document.getElementById('profile-name-input').value,
          color: selectedEditColor
        })
      });
      const data = await res.json();
      if (!res.ok) return showToast(data.error, true);
      state.token = data.token;
      state.user = data.user;
      sessionStorage.setItem('chattery_token', data.token);
      renderProfileFooter();
      state.socket.emit('profile:sync', { username: state.user.username, color: state.user.color });
      document.getElementById('profile-modal').classList.add('hidden');
      showToast('Profile updated!');
    };

    // Sign Out
    document.getElementById('signout-btn').onclick = () => {
      sessionStorage.removeItem('chattery_token');
      if (state.socket) state.socket.disconnect();
      state.token = null;
      state.user = null;
      els.appShell.classList.add('hidden');
      els.authScreen.classList.remove('hidden');
    };

    // Theme & Mobile Drawer
    document.getElementById('theme-toggle').onclick = () => {
      const isDark = document.documentElement.classList.toggle('dark');
      document.getElementById('theme-icon').className = isDark ? 'fa-solid fa-sun text-sm' : 'fa-solid fa-moon text-sm';
    };
    document.getElementById('open-sidebar-btn').onclick = () => {
      document.getElementById('sidebar').classList.remove('-translate-x-full');
      document.getElementById('sidebar-backdrop').classList.remove('hidden');
    };
    const closeDrawer = () => {
      document.getElementById('sidebar').classList.add('-translate-x-full');
      document.getElementById('sidebar-backdrop').classList.add('hidden');
    };
    document.getElementById('close-sidebar-btn').onclick = closeDrawer;
    document.getElementById('sidebar-backdrop').onclick = closeDrawer;

    // Auto-resume session if token exists
    (async function restoreSession() {
      if (!state.token) return;
      try {
        const res = await fetch('/api/auth/me', { headers: { Authorization: \`Bearer \${state.token}\` } });
        if (res.ok) {
          const data = await res.json();
          completeAuth(state.token, data.user);
        } else {
          sessionStorage.removeItem('chattery_token');
        }
      } catch (e) {}
    })();
  </script>
</body>
</html>`;

app.get('*', (req, res) => {
  res.setHeader('Content-Type', 'text/html');
  res.send(HTML_APP);
});

// =========================================================================
// 5. START SERVER
// =========================================================================
initDatabase().then(() => {
  server.listen(PORT, () => {
    console.log(`Chattery server running on http://localhost:${PORT}`);
  });
}).catch(err => {
  console.error('Failed to initialize database:', err);
  process.exit(1);
});