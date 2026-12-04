const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'chattery-secret-key-change-in-production';
const DB_FILE = path.join(__dirname, 'chattery-data.json');

let db = {
  users: [],
  rooms: [
    { id: 'general', name: 'general', topic: 'Welcome to Chattery! General discussion for everyone.', createdBy: 'System' },
    { id: 'random', name: 'random', topic: 'Off-topic banter, memes, and random thoughts.', createdBy: 'System' },
    { id: 'tech-talk', name: 'tech-talk', topic: 'Coding, gadgets, software, and tech news.', createdBy: 'System' },
    { id: 'gaming', name: 'gaming', topic: 'Find teammates and talk about your favorite games.', createdBy: 'System' }
  ],
  messages: {
    general: [],
    random: [],
    'tech-talk': [],
    gaming: []
  }
};

function loadDB() {
  try {
    if (fs.existsSync(DB_FILE)) {
      const raw = fs.readFileSync(DB_FILE, 'utf8');
      db = { ...db, ...JSON.parse(raw) };
    } else {
      saveDB();
    }
  } catch (err) {
    console.error('Error loading DB:', err);
  }
}

function saveDB() {
  try {
    fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), 'utf8');
  } catch (err) {
    console.error('Error saving DB:', err);
  }
}

loadDB();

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

    const exists = db.users.find(
      u => u.email === cleanEmail || u.username.toLowerCase() === cleanUsername.toLowerCase()
    );
    if (exists) {
      return res.status(409).json({ error: 'Username or email is already registered.' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const newUser = {
      id: 'usr_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7),
      username: cleanUsername,
      email: cleanEmail,
      passwordHash,
      color: color || '#6366f1',
      createdAt: new Date().toISOString()
    };

    db.users.push(newUser);
    saveDB();

    const payload = { id: newUser.id, username: newUser.username, email: newUser.email, color: newUser.color };
    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '14d' });
    res.json({ token, user: payload });
  } catch (err) {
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
    const user = db.users.find(
      u => u.email === loginId || u.username.toLowerCase() === loginId
    );
    if (!user) return res.status(401).json({ error: 'Invalid credentials.' });

    const valid = await bcrypt.compare(password, user.passwordHash);
    if (!valid) return res.status(401).json({ error: 'Invalid credentials.' });

    const payload = { id: user.id, username: user.username, email: user.email, color: user.color };
    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '14d' });
    res.json({ token, user: payload });
  } catch (err) {
    res.status(500).json({ error: 'Server error during login.' });
  }
});

app.get('/api/auth/me', authenticateToken, (req, res) => {
  const user = db.users.find(u => u.id === req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found' });
  res.json({ user: { id: user.id, username: user.username, email: user.email, color: user.color } });
});

app.get('/api/rooms', authenticateToken, (req, res) => {
  res.json({ rooms: db.rooms });
});

app.post('/api/rooms', authenticateToken, (req, res) => {
  const { name, topic } = req.body;
  if (!name) return res.status(400).json({ error: 'Room name is required.' });

  const slug = name.trim().toLowerCase().replace(/[^a-z0-9-_]/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '');
  if (!slug || slug.length < 2) {
    return res.status(400).json({ error: 'Room name must contain at least 2 valid characters.' });
  }
  if (db.rooms.find(r => r.id === slug)) {
    return res.status(409).json({ error: 'A room with that name already exists.' });
  }

  const newRoom = {
    id: slug,
    name: slug,
    topic: (topic || '').trim() || 'Discussion in #' + slug,
    createdBy: req.user.username
  };
  db.rooms.push(newRoom);
  db.messages[slug] = [];
  saveDB();

  io.emit('room:created', newRoom);
  res.json({ room: newRoom });
});

app.get('/api/rooms/:roomId/messages', authenticateToken, (req, res) => {
  const { roomId } = req.params;
  if (!db.messages[roomId]) return res.status(404).json({ error: 'Room not found' });
  res.json({ messages: db.messages[roomId].slice(-100) });
});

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

  socket.on('message:send', ({ roomId, text }) => {
    if (!roomId || !text || !text.trim()) return;
    if (!db.messages[roomId]) db.messages[roomId] = [];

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

    db.messages[roomId].push(msg);
    if (db.messages[roomId].length > 500) {
      db.messages[roomId] = db.messages[roomId].slice(-500);
    }
    saveDB();
    io.to(roomId).emit('message:new', msg);
  });

  socket.on('message:react', ({ roomId, messageId, emoji }) => {
    const list = db.messages[roomId];
    if (!list) return;
    const msg = list.find(m => m.id === messageId);
    if (!msg) return;

    if (!msg.reactions[emoji]) msg.reactions[emoji] = [];
    const idx = msg.reactions[emoji].indexOf(socket.user.username);
    if (idx === -1) {
      msg.reactions[emoji].push(socket.user.username);
    } else {
      msg.reactions[emoji].splice(idx, 1);
      if (msg.reactions[emoji].length === 0) delete msg.reactions[emoji];
    }
    saveDB();
    io.to(roomId).emit('message:updated', msg);
  });

  socket.on('message:delete', ({ roomId, messageId }) => {
    const list = db.messages[roomId];
    if (!list) return;
    const idx = list.findIndex(m => m.id === messageId && m.userId === socket.user.id);
    if (idx !== -1) {
      list.splice(idx, 1);
      saveDB();
      io.to(roomId).emit('message:deleted', { roomId, messageId });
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

server.listen(PORT, () => {
  console.log('Chattery server running on port ' + PORT);
});
