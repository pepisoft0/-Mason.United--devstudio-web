const express = require('express');
const session = require('express-session');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const DB = path.join(__dirname, 'users.json');
const produccion = process.env.NODE_ENV === 'production';

if (produccion) app.set('trust proxy', 1);

app.use(express.json({ limit: '10kb' }));
app.use(session({
  secret: process.env.SESSION_SECRET || 'solo-para-desarrollo',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: produccion, maxAge: 2 * 60 * 60 * 1000 }
}));
app.use(express.static(path.join(__dirname, 'public')));

const leer = () => { try { return JSON.parse(fs.readFileSync(DB, 'utf8')); } catch { return {}; } };
const guardar = u => fs.writeFileSync(DB, JSON.stringify(u, null, 2));
const emailOk = e => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e) && e.length <= 100;
const DUMMY = bcrypt.hashSync('relleno-para-igualar-tiempos', 10);

const limitador = rateLimit({
  windowMs: 15 * 60 * 1000, max: 10, standardHeaders: true, legacyHeaders: false,
  message: { error: 'Demasiados intentos. Espera unos minutos.' }
});

app.post('/api/registro', limitador, async (req, res) => {
  const { nombre, correo, clave } = req.body || {};
  const email = String(correo || '').trim().toLowerCase();
  if (typeof nombre !== 'string' || !nombre.trim() || nombre.length > 40)
    return res.status(400).json({ error: 'Nombre no válido.' });
  if (!emailOk(email))
    return res.status(400).json({ error: 'Correo no válido.' });
  if (typeof clave !== 'string' || clave.length < 8 || clave.length > 72 ||
      !/[A-Za-z]/.test(clave) || !/\d/.test(clave))
    return res.status(400).json({ error: 'La contraseña necesita 8 caracteres, letras y números.' });
  const usuarios = leer();
  if (usuarios[email])
    return res.status(409).json({ error: 'No se pudo crear la cuenta con esos datos.' });
  usuarios[email] = { nombre: nombre.trim(), hash: await bcrypt.hash(clave, 10) };
  guardar(usuarios);
  res.status(201).json({ ok: true });
});

app.post('/api/login', limitador, async (req, res) => {
  const { correo, clave } = req.body || {};
  const email = String(correo || '').trim().toLowerCase();
  const usuario = leer()[email];
  const coincide = await bcrypt.compare(String(clave || ''), usuario ? usuario.hash : DUMMY);
  if (!usuario || !coincide)
    return res.status(401).json({ error: 'Correo o contraseña incorrectos.' });
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'Error del servidor.' });
    req.session.usuario = { email, nombre: usuario.nombre };
    res.json({ ok: true, nombre: usuario.nombre, correo: email });
  });
});

app.get('/api/yo', (req, res) => {
  if (!req.session.usuario) return res.status(401).json({ error: 'No hay sesión.' });
  res.json({ nombre: req.session.usuario.nombre, correo: req.session.usuario.email });
});

app.post('/api/salir', (req, res) => {
  req.session.destroy(() => { res.clearCookie('connect.sid'); res.json({ ok: true }); });
});

app.listen(PORT, () => console.log(`Servidor listo en el puerto ${PORT}`));
