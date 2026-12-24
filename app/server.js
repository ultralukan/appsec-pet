const express = require('express');
const helmet = require('helmet');
const jwt = require('jsonwebtoken');
const app = express();

app.use(helmet());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

// ---------- In-memory store ----------
const users = [
  { id: 1, username: 'admin', email: 'admin@example.com', password: 'admin123', role: 'admin' },
  { id: 2, username: 'alice', email: 'alice@example.com', password: 'alice123', role: 'user' },
  { id: 3, username: 'bob',   email: 'bob@example.com',   password: 'bob123',   role: 'user' },
];

const notes = [
  { id: 1, userId: 1, content: 'Admin note' },
  { id: 2, userId: 2, content: 'Alice note' },
];

// Секрет из переменной окружения — не в коде
const JWT_SECRET = process.env.JWT_SECRET || 'dev-only-secret-change-in-prod';

// ---------- Helpers ----------
function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function auth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (e) {
    res.status(401).json({ error: 'Invalid token' });
  }
}

// ---------- Безопасные endpoints ----------

// Reflected XSS → экранирование
app.get('/search', (req, res) => {
  const q = escapeHtml(req.query.q || '');
  res.send(`<html><body><h1>Search: ${q}</h1><a href="/">Back</a></body></html>`);
});

// Stored XSS → экранирование на выходе
app.post('/api/notes', auth, (req, res) => {
  const { content } = req.body;
  const note = { id: notes.length + 1, userId: req.user.id, content };
  notes.push(note);
  res.json({ id: note.id, userId: note.userId });
});

app.get('/api/notes', auth, (req, res) => {
  const list = notes.filter(n => n.userId === req.user.id);
  const items = list.map(n => `<li>${escapeHtml(n.content)}</li>`).join('');
  res.send(`<html><body><h1>Notes</h1><ul>${items}</ul></body></html>`);
});

// IDOR → проверка владельца + не отдаём password/email
app.get('/api/users/:id', auth, (req, res) => {
  const id = Number(req.params.id);
  if (req.user.role !== 'admin' && req.user.id !== id) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  const user = users.find(u => u.id === id);
  if (!user) return res.status(404).json({ error: 'Not found' });
  res.json({ id: user.id, username: user.username, role: user.role });
});

// Weak JWT → сильный секрет, короткий срок, без пароля в payload
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const user = users.find(u => u.username === username && u.password === password);
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });
  const token = jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    JWT_SECRET,
    { expiresIn: '15m' }
  );
  res.json({ token });
});

app.get('/api/profile', auth, (req, res) => {
  res.json({ id: req.user.id, username: req.user.username, role: req.user.role });
});

// Инъекция через eval → безопасный фильтр
app.get('/api/users', auth, (req, res) => {
  const username = req.query.username || '';
  const result = username
    ? users.filter(u => u.username.toLowerCase().includes(username.toLowerCase()))
    : users;
  res.json(result.map(u => ({ id: u.id, username: u.username })));
});

// Open Redirect → allowlist
app.get('/redirect', (req, res) => {
  const allowed = ['/', '/search', '/api/notes'];
  const url = req.query.url || '/';
  if (allowed.includes(url)) {
    return res.redirect(url);
  }
  res.redirect('/');
});

// Health
app.get('/health', (req, res) => res.json({ status: 'ok' }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server on port ${PORT}`));