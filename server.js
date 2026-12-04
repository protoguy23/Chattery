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

// --- Pure JS Persistent JSON Database (Zero native compilation issues on Render) ---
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
      const parsed = JSON.parse(raw);
      db = { ...db, ...parsed };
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

// --- Auth Middleware ---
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

// --- Auth API Endpoints ---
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
    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }

    const valid = await bcrypt.compare(password, user.passwordHash);
    if (!valid) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }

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

app.patch('/api/auth/profile', authenticateToken, (req, res) => {
  const user = db.users.find(u => u.id === req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found' });
  if (req.body.color) user.color = req.body.color;
  saveDB();
  const payload = { id: user.id, username: user.username, email: user.email, color: user.color };
  const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '14d' });
  res.json({ token, user: payload });
});

// --- Rooms & Messages API ---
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
    topic: (topic || '').trim() || `Discussion in #${slug}`,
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

// --- Real-Time Socket.IO Chat Engine ---
const onlineUsers = new Map(); // socket.id -> { user, roomId }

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

  socket.on('user:updated', (updatedUser) => {
    socket.user = updatedUser;
    const entry = onlineUsers.get(socket.id);
    if (entry) {
      entry.user = updatedUser;
      if (entry.roomId) broadcastRoomPresence(entry.roomId);
    }
  });

  socket.on('disconnect', () => {
    const entry = onlineUsers.get(socket.id);
    onlineUsers.delete(socket.id);
    if (entry && entry.roomId) {
      broadcastRoomPresence(entry.roomId);
    }
  });
});

// --- Serve Complete Frontend Application ---
const HTML_APP = `<!DOCTYPE html>
<html lang="en" class="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Chattery — Real-Time Rooms & Chat</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <script src="/socket.io/socket.io.js"></script>
  <style>
    ::-webkit-scrollbar { width: 6px; height: 6px; }
    ::-webkit-scrollbar-track { background: transparent; }
    ::-webkit-scrollbar-thumb { background: rgba(148, 163, 184, 0.25); border-radius: 999px; }
    ::-webkit-scrollbar-thumb:hover { background: rgba(148, 163, 184, 0.45); }
  </style>
</head>
<body class="bg-slate-950 text-slate-100 h-screen overflow-hidden flex font-sans antialiased">

  <!-- AUTH MODAL / SCREEN -->
  <div id="authScreen" class="fixed inset-0 z-50 bg-slate-950 flex items-center justify-center p-4">
    <div class="w-full max-w-md bg-slate-900 border border-slate-800 rounded-2xl p-8 shadow-2xl">
      <div class="flex items-center gap-3 mb-6">
        <div class="w-10 h-10 rounded-xl bg-indigo-600 flex items-center justify-center font-bold text-xl text-white shadow-lg shadow-indigo-600/30">C</div>
        <div>
          <h1 class="text-2xl font-bold tracking-tight">Chattery</h1>
          <p class="text-xs text-slate-400">Real-time multi-room chat</p>
        </div>
      </div>

      <div class="flex bg-slate-800/80 p-1 rounded-xl mb-6">
        <button id="tabLogin" onclick="switchAuthTab('login')" class="flex-1 py-2 text-sm font-medium rounded-lg bg-indigo-600 text-white transition">Sign In</button>
        <button id="tabRegister" onclick="switchAuthTab('register')" class="flex-1 py-2 text-sm font-medium rounded-lg text-slate-400 hover:text-white transition">Create Account</button>
      </div>

      <div id="authError" class="hidden mb-4 p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 text-sm"></div>

      <form id="authForm" onsubmit="handleAuthSubmit(event)" class="space-y-4">
        <div id="registerFields" class="hidden space-y-4">
          <div>
            <label class="block text-xs font-medium text-slate-400 uppercase tracking-wider mb-1">Username</label>
            <input id="regUsername" type="text" placeholder="e.g. AlexDev" class="w-full px-3.5 py-2.5 bg-slate-800 border border-slate-700 rounded-xl text-sm focus:outline-none focus:border-indigo-500" />
          </div>
          <div>
            <label class="block text-xs font-medium text-slate-400 uppercase tracking-wider mb-1">Avatar Color</label>
            <div class="flex gap-2" id="colorSwatches"></div>
          </div>
        </div>

        <div>
          <label id="emailLabel" class="block text-xs font-medium text-slate-400 uppercase tracking-wider mb-1">Email or Username</label>
          <input id="authEmail" type="text" required placeholder="you@example.com" class="w-full px-3.5 py-2.5 bg-slate-800 border border-slate-700 rounded-xl text-sm focus:outline-none focus:border-indigo-500" />
        </div>

        <div>
          <label class="block text-xs font-medium text-slate-400 uppercase tracking-wider mb-1">Password</label>
          <input id="authPassword" type="password" required placeholder="••••••••" class="w-full px-3.5 py-2.5 bg-slate-800 border border-slate-700 rounded-xl text-sm focus:outline-none focus:border-indigo-500" />
        </div>

        <button id="authSubmitBtn" type="submit" class="w-full py-2.5 bg-indigo-600 hover:bg-indigo-500 text-white font-semibold rounded-xl transition shadow-lg shadow-indigo-600/25">
          Sign In
        </button>
      </form>
    </div>
  </div>

  <!-- MAIN APP LAYOUT -->
  <div id="appLayout" class="hidden w-full h-full flex">
    <!-- Left Sidebar: Rooms -->
    <aside class="w-64 bg-slate-900 border-r border-slate-800 flex flex-col shrink-0">
      <div class="h-14 px-4 border-b border-slate-800 flex items-center justify-between">
        <div class="flex items-center gap-2.5">
          <div class="w-7 h-7 rounded-lg bg-indigo-600 flex items-center justify-center font-bold text-sm">C</div>
          <span class="font-bold text-base tracking-tight">Chattery</span>
        </div>
        <button onclick="openNewRoomModal()" title="Create Room" class="p-1.5 rounded-lg bg-slate-800 hover:bg-indigo-600 text-slate-300 hover:text-white transition text-xs font-bold">+ Room</button>
      </div>

      <div class="flex-1 overflow-y-auto p-3 space-y-1">
        <div class="px-2 py-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500">Channels</div>
        <div id="roomList" class="space-y-0.5"></div>
      </div>

      <!-- Current User Bar -->
      <div class="p-3 border-t border-slate-800 bg-slate-900/90 flex items-center justify-between gap-2">
        <div class="flex items-center gap-2.5 min-w-0">
          <div id="myAvatar" class="w-8 h-8 rounded-full flex items-center justify-center font-bold text-sm text-white shrink-0"></div>
          <div class="truncate">
            <div id="myUsername" class="text-sm font-semibold truncate"></div>
            <div class="text-[11px] text-emerald-400 flex items-center gap-1"><span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span> Online</div>
          </div>
        </div>
        <button onclick="logout()" title="Sign Out" class="px-2.5 py-1.5 text-xs bg-slate-800 hover:bg-red-500/20 hover:text-red-400 text-slate-400 rounded-lg transition">Logout</button>
      </div>
    </aside>

    <!-- Center: Chat Feed -->
    <main class="flex-1 flex flex-col min-w-0 bg-slate-950">
      <header class="h-14 px-5 border-b border-slate-800 flex items-center justify-between bg-slate-900/50 shrink-0">
        <div class="min-w-0">
          <div class="flex items-center gap-2">
            <span class="text-slate-500 font-bold text-lg">#</span>
            <h2 id="activeRoomName" class="font-bold text-base truncate">general</h2>
          </div>
          <p id="activeRoomTopic" class="text-xs text-slate-400 truncate"></p>
        </div>
      </header>

      <div id="messagesContainer" class="flex-1 overflow-y-auto p-5 space-y-4"></div>

      <div id="typingIndicator" class="h-6 px-5 text-xs text-slate-400 italic flex items-center"></div>

      <form onsubmit="sendMessage(event)" class="p-4 pt-1 shrink-0">
        <div class="flex items-center gap-2 bg-slate-900 border border-slate-800 focus-within:border-indigo-500 rounded-xl px-3.5 py-2">
          <input id="messageInput" type="text" autocomplete="off" oninput="handleTyping()" placeholder="Message #general..." class="flex-1 bg-transparent text-sm focus:outline-none" />
          <button type="submit" class="px-4 py-1.5 bg-indigo-600 hover:bg-indigo-500 text-white text-sm font-medium rounded-lg transition">Send</button>
        </div>
      </form>
    </main>

    <!-- Right Sidebar: Online Members -->
    <aside class="hidden md:flex w-56 bg-slate-900 border-l border-slate-800 flex-col shrink-0">
      <div class="h-14 px-4 border-b border-slate-800 flex items-center">
        <span id="onlineCountLabel" class="text-xs font-semibold uppercase tracking-wider text-slate-400">Online — 0</span>
      </div>
      <div id="memberList" class="flex-1 overflow-y-auto p-3 space-y-2"></div>
    </aside>
  </div>

  <!-- CREATE ROOM MODAL -->
  <div id="newRoomModal" class="hidden fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex items-center justify-center p-4">
    <div class="w-full max-w-sm bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl">
      <h3 class="text-lg font-bold mb-4">Create a Channel</h3>
      <form onsubmit="createRoom(event)" class="space-y-4">
        <div>
          <label class="block text-xs font-medium text-slate-400 uppercase mb-1">Channel Name</label>
          <input id="newRoomName" type="text" required placeholder="e.g. music" class="w-full px-3 py-2 bg-slate-800 border border-slate-700 rounded-xl text-sm focus:outline-none focus:border-indigo-500" />
        </div>
        <div>
          <label class="block text-xs font-medium text-slate-400 uppercase mb-1">Topic (Optional)</label>
          <input id="newRoomTopic" type="text" placeholder="Share your favorite tracks" class="w-full px-3 py-2 bg-slate-800 border border-slate-700 rounded-xl text-sm focus:outline-none focus:border-indigo-500" />
        </div>
        <div class="flex justify-end gap-2 pt-2">
          <button type="button" onclick="closeNewRoomModal()" class="px-4 py-2 text-sm text-slate-400 hover:text-white">Cancel</button>
          <button type="submit" class="px-4 py-2 bg-indigo-600 hover:bg-indigo-500 text-white text-sm font-medium rounded-xl">Create</button>
        </div>
      </form>
    </div>
  </div>

  <script>
    const COLORS = ['#6366f1', '#ec4899', '#10b981', '#f59e0b', '#3b82f6', '#8b5cf6', '#ef4444'];
    let selectedColor = COLORS[0];
    let authMode = 'login';
    let token = localStorage.getItem('chattery_token');
    let currentUser = null;
    let rooms = [];
    let activeRoomId = 'general';
    let socket = null;
    let typingUsers = new Set();
    let typingTimeout = null;

    // Render color swatches
    const swatchContainer = document.getElementById('colorSwatches');
    COLORS.forEach(c => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'w-7 h-7 rounded-full border-2 transition ' + (c === selectedColor ? 'border-white scale-110' : 'border-transparent');
      btn.style.backgroundColor = c;
      btn.onclick = () => {
        selectedColor = c;
        Array.from(swatchContainer.children).forEach(el => el.className = 'w-7 h-7 rounded-full border-2 border-transparent transition');
        btn.className = 'w-7 h-7 rounded-full border-2 border-white scale-110 transition';
      };
      swatchContainer.appendChild(btn);
    });

    function switchAuthTab(mode) {
      authMode = mode;
      document.getElementById('authError').classList.add('hidden');
      document.getElementById('tabLogin').className = mode === 'login' ? 'flex-1 py-2 text-sm font-medium rounded-lg bg-indigo-600 text-white transition' : 'flex-1 py-2 text-sm font-medium rounded-lg text-slate-400 hover:text-white transition';
      document.getElementById('tabRegister').className = mode === 'register' ? 'flex-1 py-2 text-sm font-medium rounded-lg bg-indigo-600 text-white transition' : 'flex-1 py-2 text-sm font-medium rounded-lg text-slate-400 hover:text-white transition';
      document.getElementById('registerFields').classList.toggle('hidden', mode === 'login');
      document.getElementById('emailLabel').textContent = mode === 'login' ? 'Email or Username' : 'Email Address';
      document.getElementById('authSubmitBtn').textContent = mode === 'login' ? 'Sign In' : 'Create Account';
    }

    async function handleAuthSubmit(e) {
      e.preventDefault();
      const errBox = document.getElementById('authError');
      errBox.classList.add('hidden');

      const email = document.getElementById('authEmail').value;
      const password = document.getElementById('authPassword').value;
      const username = document.getElementById('regUsername').value;

      const endpoint = authMode === 'login' ? '/api/auth/login' : '/api/auth/register';
      const body = authMode === 'login' ? { email, password } : { username, email, password, color: selectedColor };

      try {
        const res = await fetch(endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body)
        });
        const data = await res.json();
        if (!res.ok) {
          errBox.textContent = data.error || 'Authentication failed';
          errBox.classList.remove('hidden');
          return;
        }
        token = data.token;
        localStorage.setItem('chattery_token', token);
        currentUser = data.user;
        initApp();
      } catch (err) {
        errBox.textContent = 'Network error. Please try again.';
        errBox.classList.remove('hidden');
      }
    }

    function logout() {
      localStorage.removeItem('chattery_token');
      location.reload();
    }

    async function checkSession() {
      if (!token) return;
      try {
        const res = await fetch('/api/auth/me', {
          headers: { 'Authorization': 'Bearer ' + token }
        });
        if (!res.ok) {
          localStorage.removeItem('chattery_token');
          return;
        }
        const data = await res.json();
        currentUser = data.user;
        initApp();
      } catch (err) {}
    }

    async function initApp() {
      document.getElementById('authScreen').classList.add('hidden');
      document.getElementById('appLayout').classList.remove('hidden');

      document.getElementById('myUsername').textContent = currentUser.username;
      const avatar = document.getElementById('myAvatar');
      avatar.textContent = currentUser.username[0].toUpperCase();
      avatar.style.backgroundColor = currentUser.color;

      await loadRooms();
      connectSocket();
      joinRoom(activeRoomId);
    }

    async function loadRooms() {
      const res = await fetch('/api/rooms', { headers: { 'Authorization': 'Bearer ' + token } });
      const data = await res.json();
      rooms = data.rooms || [];
      renderRooms();
    }

    function renderRooms() {
      const list = document.getElementById('roomList');
      list.innerHTML = '';
      rooms.forEach(r => {
        const active = r.id === activeRoomId;
        const btn = document.createElement('button');
        btn.className = 'w-full text-left px-3 py-2 rounded-lg text-sm flex items-center gap-2 transition ' +
          (active ? 'bg-indigo-600/20 text-indigo-300 font-semibold' : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-200');
        btn.innerHTML = '<span class="text-slate-500">#</span><span class="truncate">' + escapeHtml(r.name) + '</span>';
        btn.onclick = () => joinRoom(r.id);
        list.appendChild(btn);
      });
    }

    async function joinRoom(roomId) {
      activeRoomId = roomId;
      typingUsers.clear();
      renderTyping();
      renderRooms();

      const room = rooms.find(r => r.id === roomId);
      document.getElementById('activeRoomName').textContent = room ? room.name : roomId;
      document.getElementById('activeRoomTopic').textContent = room ? room.topic : '';
      document.getElementById('messageInput').placeholder = 'Message #' + (room ? room.name : roomId) + '...';

      if (socket) socket.emit('room:join', roomId);

      const res = await fetch('/api/rooms/' + roomId + '/messages', {
        headers: { 'Authorization': 'Bearer ' + token }
      });
      const data = await res.json();
      const container = document.getElementById('messagesContainer');
      container.innerHTML = '';
      (data.messages || []).forEach(appendMessage);
      container.scrollTop = container.scrollHeight;
    }

    function connectSocket() {
      socket = io({ auth: { token } });

      socket.on('room:created', (room) => {
        if (!rooms.find(r => r.id === room.id)) {
          rooms.push(room);
          renderRooms();
        }
      });

      socket.on('room:presence', ({ roomId, members }) => {
        if (roomId !== activeRoomId) return;
        document.getElementById('onlineCountLabel').textContent = 'Online — ' + members.length;
        const list = document.getElementById('memberList');
        list.innerHTML = '';
        members.forEach(m => {
          const div = document.createElement('div');
          div.className = 'flex items-center gap-2.5 px-2 py-1.5 rounded-lg';
          div.innerHTML = \`
            <div class="w-7 h-7 rounded-full flex items-center justify-center text-xs font-bold text-white" style="background:\${m.color}">\${escapeHtml(m.username[0].toUpperCase())}</div>
            <span class="text-sm text-slate-200 truncate">\${escapeHtml(m.username)}</span>
          \`;
          list.appendChild(div);
        });
      });

      socket.on('message:new', (msg) => {
        if (msg.roomId !== activeRoomId) return;
        appendMessage(msg);
        const container = document.getElementById('messagesContainer');
        container.scrollTop = container.scrollHeight;
      });

      socket.on('message:updated', (msg) => {
        if (msg.roomId !== activeRoomId) return;
        const el = document.getElementById('msg-' + msg.id);
        if (el) el.replaceWith(createMessageElement(msg));
      });

      socket.on('message:deleted', ({ roomId, messageId }) => {
        if (roomId !== activeRoomId) return;
        const el = document.getElementById('msg-' + messageId);
        if (el) el.remove();
      });

      socket.on('typing:update', ({ roomId, username, isTyping }) => {
        if (roomId !== activeRoomId || username === currentUser.username) return;
        if (isTyping) typingUsers.add(username);
        else typingUsers.delete(username);
        renderTyping();
      });
    }

    function createMessageElement(msg) {
      const wrapper = document.createElement('div');
      wrapper.id = 'msg-' + msg.id;
      wrapper.className = 'group flex items-start gap-3 hover:bg-slate-900/40 -mx-2 px-2 py-1.5 rounded-xl transition';

      const time = new Date(msg.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      const isMine = msg.userId === currentUser.id;

      let reactionsHtml = '';
      for (const [emoji, users] of Object.entries(msg.reactions || {})) {
        const reacted = users.includes(currentUser.username);
        reactionsHtml += \`<button onclick="toggleReaction('\${msg.id}', '\${emoji}')" class="px-2 py-0.5 rounded-full text-xs border \${reacted ? 'bg-indigo-600/30 border-indigo-500 text-indigo-200' : 'bg-slate-800 border-slate-700 text-slate-300'} hover:border-indigo-400 transition">\${emoji} \${users.length}</button>\`;
      }

      wrapper.innerHTML = \`
        <div class="w-9 h-9 rounded-full flex items-center justify-center font-bold text-sm text-white shrink-0 mt-0.5" style="background:\${msg.color}">
          \${escapeHtml(msg.username[0].toUpperCase())}
        </div>
        <div class="flex-1 min-w-0">
          <div class="flex items-baseline gap-2">
            <span class="font-semibold text-sm" style="color:\${msg.color}">\${escapeHtml(msg.username)}</span>
            <span class="text-[11px] text-slate-500">\${time}</span>
          </div>
          <p class="text-sm text-slate-200 break-words whitespace-pre-wrap mt-0.5">\${escapeHtml(msg.text)}</p>
          <div class="flex flex-wrap gap-1.5 mt-1.5">\${reactionsHtml}</div>
        </div>
        <div class="opacity-0 group-hover:opacity-100 flex items-center gap-1 bg-slate-800 border border-slate-700 rounded-lg px-1.5 py-1 transition">
          <button onclick="toggleReaction('\${msg.id}', '👍')" class="hover:scale-125 transition text-xs px-1">👍</button>
          <button onclick="toggleReaction('\${msg.id}', '❤️')" class="hover:scale-125 transition text-xs px-1">❤️</button>
          <button onclick="toggleReaction('\${msg.id}', '😂')" class="hover:scale-125 transition text-xs px-1">😂</button>
          \${isMine ? \`<button onclick="deleteMessage('\${msg.id}')" class="text-xs text-red-400 hover:text-red-300 px-1.5 font-medium">Del</button>\` : ''}
        </div>
      \`;
      return wrapper;
    }

    function appendMessage(msg) {
      document.getElementById('messagesContainer').appendChild(createMessageElement(msg));
    }

    function sendMessage(e) {
      e.preventDefault();
      const input = document.getElementById('messageInput');
      const text = input.value.trim();
      if (!text || !socket) return;
      socket.emit('message:send', { roomId: activeRoomId, text });
      socket.emit('typing:stop', activeRoomId);
      input.value = '';
    }

    function toggleReaction(messageId, emoji) {
      if (socket) socket.emit('message:react', { roomId: activeRoomId, messageId, emoji });
    }

    function deleteMessage(messageId) {
      if (socket) socket.emit('message:delete', { roomId: activeRoomId, messageId });
    }

    function handleTyping() {
      if (!socket) return;
      socket.emit('typing:start', activeRoomId);
      clearTimeout(typingTimeout);
      typingTimeout = setTimeout(() => socket.emit('typing:stop', activeRoomId), 1500);
    }

    function renderTyping() {
      const el = document.getElementById('typingIndicator');
      const arr = Array.from(typingUsers);
      if (arr.length === 0) el.textContent = '';
      else if (arr.length === 1) el.textContent = arr[0] + ' is typing...';
      else el.textContent = arr.join(', ') + ' are typing...';
    }

    function openNewRoomModal() {
      document.getElementById('newRoomModal').classList.remove('hidden');
    }
    function closeNewRoomModal() {
      document.getElementById('newRoomModal').classList.add('hidden');
    }
    async function createRoom(e) {
      e.preventDefault();
      const name = document.getElementById('newRoomName').value;
      const topic = document.getElementById('newRoomTopic').value;
      const res = await fetch('/api/rooms', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
        body: JSON.stringify({ name, topic })
      });
      const data = await res.json();
      if (res.ok && data.room) {
        document.getElementById('newRoomName').value = '';
        document.getElementById('newRoomTopic').value = '';
        closeNewRoomModal();
        if (!rooms.find(r => r.id === data.room.id)) rooms.push(data.room);
        joinRoom(data.room.id);
      } else {
        alert(data.error || 'Could not create room');
      }
    }

    function escapeHtml(str) {
      return String(str).replace(/[&<>"']/g, m => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m]));
    }

    checkSession();
  </script>
</body>
</html>`;

app.get('*', (req, res) => {
  res.setHeader('Content-Type', 'text/html');
  res.send(HTML_APP);
});

server.listen(PORT, () => {
  console.log(\`Chattery server running on port \${PORT}\`);
});