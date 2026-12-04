const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const { createClient } = require('@libsql/client');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'chattery-secret-key-change-in-production';
const TURSO_DATABASE_URL = process.env.TURSO_DATABASE_URL;
const TURSO_AUTH_TOKEN = process.env.TURSO_AUTH_TOKEN;

if (!TURSO_DATABASE_URL || !TURSO_AUTH_TOKEN) {
  console.error('FATAL: TURSO_DATABASE_URL and TURSO_AUTH_TOKEN environment variables are required.');
  process.exit(1);
}

const turso = createClient({
  url: TURSO_DATABASE_URL,
  authToken: TURSO_AUTH_TOKEN
});

const DEFAULT_ROOMS = [
  { id: 'general', name: 'general', topic: 'Welcome to Chattery! General discussion for everyone.', createdBy: 'System' },
  { id: 'random', name: 'random', topic: 'Off-topic banter, memes, and random thoughts.', createdBy: 'System' },
  { id: 'tech-talk', name: 'tech-talk', topic: 'Coding, gadgets, software, and tech news.', createdBy: 'System' },
  { id: 'gaming', name: 'gaming', topic: 'Find teammates and talk about your favorite games.', createdBy: 'System' }
];

async function initDB() {
  await turso.batch([
    `CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT NOT NULL UNIQUE,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      color TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS rooms (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      topic TEXT NOT NULL,
      created_by TEXT NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS messages (
      id TEXT PRIMARY KEY,
      room_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      username TEXT NOT NULL,
      color TEXT NOT NULL,
      text TEXT NOT NULL,
      reactions TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL
    )`,
    `CREATE INDEX IF NOT EXISTS idx_messages_room ON messages(room_id, created_at)`
  ], 'write');

  const existingRooms = await turso.execute('SELECT COUNT(*) AS count FROM rooms');
  if (Number(existingRooms.rows[0].count) === 0) {
    for (const r of DEFAULT_ROOMS) {
      await turso.execute({
        sql: 'INSERT INTO rooms (id, name, topic, created_by) VALUES (?, ?, ?, ?)',
        args: [r.id, r.name, r.topic, r.createdBy]
      });
    }
  }
  console.log('Connected to Turso database');
}

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Authentication required' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid or expired token' });
    req.user = user;
    next();
  });
}

// --- Auth Routes ---
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, email, password, color } = req.body;
    if (!username || !email || !password) {
      return res.status(400).json({ error: 'Username, email, and password are required.' });
    }
    const cleanUsername = username.trim();
    const cleanEmail = email.trim().toLowerCase();

    if (cleanUsername.length < 2 || cleanUsername.length > 24) {
      return res.status(400).json({ error: 'Username must be between 2 and 24 characters.' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters.' });
    }

    const existing = await turso.execute({
      sql: 'SELECT id FROM users WHERE LOWER(email) = ? OR LOWER(username) = ?',
      args: [cleanEmail, cleanUsername.toLowerCase()]
    });
    if (existing.rows.length > 0) {
      return res.status(409).json({ error: 'Username or email is already registered.' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const newUser = {
      id: 'usr_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7),
      username: cleanUsername,
      email: cleanEmail,
      color: color || '#6366f1',
      createdAt: new Date().toISOString()
    };

    await turso.execute({
      sql: 'INSERT INTO users (id, username, email, password_hash, color, created_at) VALUES (?, ?, ?, ?, ?, ?)',
      args: [newUser.id, newUser.username, newUser.email, passwordHash, newUser.color, newUser.createdAt]
    });

    const payload = { id: newUser.id, username: newUser.username, email: newUser.email, color: newUser.color };
    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '14d' });
    res.json({ token, user: payload });
  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ error: 'Server error during registration.' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'Email/username and password are required.' });
    }
    const loginId = email.trim().toLowerCase();

    const result = await turso.execute({
      sql: 'SELECT id, username, email, password_hash, color FROM users WHERE LOWER(email) = ? OR LOWER(username) = ?',
      args: [loginId, loginId]
    });
    if (result.rows.length === 0) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }

    const user = result.rows[0];
    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }

    const payload = { id: user.id, username: user.username, email: user.email, color: user.color };
    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '14d' });
    res.json({ token, user: payload });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Server error during login.' });
  }
});

app.get('/api/auth/me', authenticateToken, async (req, res) => {
  try {
    const result = await turso.execute({
      sql: 'SELECT id, username, email, color FROM users WHERE id = ?',
      args: [req.user.id]
    });
    if (result.rows.length === 0) return res.status(404).json({ error: 'User not found' });
    const user = result.rows[0];
    res.json({ user: { id: user.id, username: user.username, email: user.email, color: user.color } });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// --- Rooms & Messages Routes ---
app.get('/api/rooms', authenticateToken, async (req, res) => {
  try {
    const result = await turso.execute('SELECT id, name, topic, created_by AS createdBy FROM rooms');
    res.json({ rooms: result.rows });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load rooms' });
  }
});

app.post('/api/rooms', authenticateToken, async (req, res) => {
  try {
    const { name, topic } = req.body;
    if (!name) return res.status(400).json({ error: 'Room name is required.' });

    const slug = name.trim().toLowerCase().replace(/[^a-z0-9-_]/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '');
    if (!slug || slug.length < 2) {
      return res.status(400).json({ error: 'Room name must contain at least 2 valid characters.' });
    }

    const existing = await turso.execute({
      sql: 'SELECT id FROM rooms WHERE id = ?',
      args: [slug]
    });
    if (existing.rows.length > 0) {
      return res.status(409).json({ error: 'A room with that name already exists.' });
    }

    const newRoom = {
      id: slug,
      name: slug,
      topic: (topic || '').trim() || 'Discussion in #' + slug,
      createdBy: req.user.username
    };

    await turso.execute({
      sql: 'INSERT INTO rooms (id, name, topic, created_by) VALUES (?, ?, ?, ?)',
      args: [newRoom.id, newRoom.name, newRoom.topic, newRoom.createdBy]
    });

    io.emit('room:created', newRoom);
    res.json({ room: newRoom });
  } catch (err) {
    res.status(500).json({ error: 'Failed to create room' });
  }
});

app.get('/api/rooms/:roomId/messages', authenticateToken, async (req, res) => {
  try {
    const { roomId } = req.params;
    const result = await turso.execute({
      sql: `SELECT id, room_id AS roomId, user_id AS userId, username, color, text, reactions, created_at AS createdAt
            FROM messages WHERE room_id = ? ORDER BY created_at DESC LIMIT 100`,
      args: [roomId]
    });
    const messages = result.rows.reverse().map(row => ({
      ...row,
      reactions: JSON.parse(row.reactions || '{}')
    }));
    res.json({ messages });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load messages' });
  }
});

// --- Socket.IO Real-Time Chat ---
const onlineUsers = new Map();

io.use((socket, next) => {
  const token = socket.handshake.auth && socket.handshake.auth.token;
  if (!token) return next(new Error('Authentication error'));
  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) return next(new Error('Authentication error'));
    socket.user = decoded;
    next();
  });
});

function broadcastRoomPresence(roomId) {
  const membersMap = new Map();
  for (const entry of onlineUsers.values()) {
    if (entry.roomId === roomId) {
      membersMap.set(entry.user.id, entry.user);
    }
  }
  io.to(roomId).emit('room:presence', {
    roomId,
    members: Array.from(membersMap.values())
  });
}

io.on('connection', (socket) => {
  onlineUsers.set(socket.id, { user: socket.user, roomId: null });

  socket.on('room:join', (roomId) => {
    const prev = onlineUsers.get(socket.id);
    if (prev && prev.roomId) {
      socket.leave(prev.roomId);
      const oldRoom = prev.roomId;
      prev.roomId = roomId;
      broadcastRoomPresence(oldRoom);
    } else {
      onlineUsers.set(socket.id, { user: socket.user, roomId });
    }
    socket.join(roomId);
    broadcastRoomPresence(roomId);
  });

  socket.on('message:send', async ({ roomId, text }) => {
    try {
      if (!roomId || !text || !text.trim()) return;

      const msg = {
        id: 'msg_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7),
        roomId,
        userId: socket.user.id,
        username: socket.user.username,
        color: socket.user.color,
        text: text.trim().slice(0, 2000),
        reactions: {},
        createdAt: new Date().toISOString()
      };

      await turso.execute({
        sql: 'INSERT INTO messages (id, room_id, user_id, username, color, text, reactions, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        args: [msg.id, msg.roomId, msg.userId, msg.username, msg.color, msg.text, '{}', msg.createdAt]
      });

      io.to(roomId).emit('message:new', msg);
    } catch (err) {
      console.error('Send message error:', err);
    }
  });

  socket.on('message:react', async ({ roomId, messageId, emoji }) => {
    try {
      const result = await turso.execute({
        sql: 'SELECT id, room_id AS roomId, user_id AS userId, username, color, text, reactions, created_at AS createdAt FROM messages WHERE id = ? AND room_id = ?',
        args: [messageId, roomId]
      });
      if (result.rows.length === 0) return;

      const row = result.rows[0];
      const reactions = JSON.parse(row.reactions || '{}');
      if (!reactions[emoji]) reactions[emoji] = [];

      const idx = reactions[emoji].indexOf(socket.user.username);
      if (idx === -1) {
        reactions[emoji].push(socket.user.username);
      } else {
        reactions[emoji].splice(idx, 1);
        if (reactions[emoji].length === 0) delete reactions[emoji];
      }

      await turso.execute({
        sql: 'UPDATE messages SET reactions = ? WHERE id = ?',
        args: [JSON.stringify(reactions), messageId]
      });

      io.to(roomId).emit('message:updated', { ...row, reactions });
    } catch (err) {
      console.error('Reaction error:', err);
    }
  });

  socket.on('message:delete', async ({ roomId, messageId }) => {
    try {
      const result = await turso.execute({
        sql: 'DELETE FROM messages WHERE id = ? AND room_id = ? AND user_id = ?',
        args: [messageId, roomId, socket.user.id]
      });
      if (result.rowsAffected > 0) {
        io.to(roomId).emit('message:deleted', { roomId, messageId });
      }
    } catch (err) {
      console.error('Delete error:', err);
    }
  });

  socket.on('typing:start', (roomId) => {
    socket.to(roomId).emit('typing:update', { roomId, username: socket.user.username, isTyping: true });
  });

  socket.on('typing:stop', (roomId) => {
    socket.to(roomId).emit('typing:update', { roomId, username: socket.user.username, isTyping: false });
  });

  socket.on('disconnect', () => {
    const entry = onlineUsers.get(socket.id);
    onlineUsers.delete(socket.id);
    if (entry && entry.roomId) {
      broadcastRoomPresence(entry.roomId);
    }
  });
});

app.use((req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

initDB()
  .then(() => {
    server.listen(PORT, () => {
      console.log('Chattery server running on port ' + PORT);
    });
  })
  .catch((err) => {
    console.error('Failed to initialize Turso DB:', err);
    process.exit(1);
  });
