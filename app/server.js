const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();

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

// Намеренно слабый секрет — gitleaks должен найти
const JWT_SECRET = 'hardcoded-jwt-secret-12345';

// Фейковый GitHub token — для срабатывания gitleaks
const FAKE_GH_TOKEN = 'ghp_1234567890abcdefghijklmnopqrstuvwxyz';

// ---------- Уязвимые endpoints ----------

// 1. Reflected XSS
app.get('/search', (req, res) => {
  const q = req.query.q || '';
  res.send(`<html><body><h1>Search: ${q}</h1><a href="/">Back</a></body></html>`);
});

// 2. Stored XSS
app.post('/api/notes', (req, res) => {
  const { userId, content } = req.body;
  const note = { id: notes.length + 1, userId, content };
  notes.push(note);
  res.json(note);
});

app.get('/api/notes', (req, res) => {
  const userId = req.query.userId;
  const list = notes.filter(n => n.userId == userId);
  res.send(`<html><body><h1>Notes</h1><ul>${list.map(n => `<li>${n.content}</li>`).join('')}</ul></body></html>`);
});

// 3. IDOR — без проверки авторизации
app.get('/api/users/:id', (req, res) => {
  const user = users.find(u => u.id == req.params.id);
  if (!user) return res.status(404).json({ error: 'Not found' });
  res.json(user);
});

// 4. Weak JWT — слабый секрет, долгий срок, пароль внутри payload
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const user = users.find(u => u.username === username && u.password === password);
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });
  const token = jwt.sign(
    { id: user.id, username: user.username, password: user.password },
    JWT_SECRET,
    { expiresIn: '365d' }
  );
  res.json({ token });
});

app.get('/api/profile', (req, res) => {
  const auth = req.headers.authorization || '';
  try {
    const decoded = jwt.verify(auth.replace('Bearer ', ''), JWT_SECRET);
    res.json(decoded);
  } catch (e) {
    res.status(401).json({ error: 'Invalid token' });
  }
});

// 5. Инъекция через eval
app.get('/api/users', (req, res) => {
  const username = req.query.username || '';
  let result = users;
  if (username) {
    result = users.filter(u => {
      try {
        return eval(`u.username == "${username}"`);
      } catch (e) { return false; }
    });
  }
  res.json(result.map(u => ({ id: u.id, username: u.username })));
});

// 6. Open Redirect
app.get('/redirect', (req, res) => {
  res.redirect(req.query.url || '/');
});

// Health
app.get('/health', (req, res) => res.json({ status: 'ok', fakeToken: FAKE_GH_TOKEN }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server on port ${PORT}`));