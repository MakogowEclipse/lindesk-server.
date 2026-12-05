require('dotenv').config();
const express = require('express'), http = require('http'), cors = require('cors');
const { Pool } = require('pg'), bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken');
const { Server } = require('socket.io');

const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
const SECRET = process.env.JWT_SECRET;
const q = (t, p) => pool.query(t, p);
const app = express(); app.set('trust proxy', 1); app.use(cors()); app.use(express.json({ limit: '8mb' }));
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

async function init() {
  await q(`create table if not exists users(id serial primary key, username text unique not null,
    email text unique not null, password_hash text not null, created_at timestamptz default now());
  create table if not exists chat_groups(id serial primary key, name text not null, code text unique not null, owner_id int);
  create table if not exists members(group_id int, user_id int, primary key(group_id, user_id));
  create table if not exists messages(id serial primary key, group_id int, username text, text text, created_at timestamptz default now());
  create table if not exists friendships(a int, b int, status text, primary key(a,b));
  create table if not exists channels(id serial primary key, group_id int, name text, type text);
  alter table messages add column if not exists channel_id int;
  create index if not exists messages_channel_idx on messages(channel_id, id);
  alter table messages add column if not exists edited boolean default false;
  alter table messages add column if not exists pinned boolean default false;
  alter table messages add column if not exists reply_to int;
  alter table messages add column if not exists fwd text;
  alter table users add column if not exists avatar text;
  alter table users add column if not exists status text default 'online';
  alter table chat_groups add column if not exists avatar text;
  alter table members add column if not exists role text default 'member';
  alter table channels add column if not exists perm_view text default 'all';
  alter table channels add column if not exists perm_write text default 'all';
  alter table users add column if not exists banner text;
  alter table users add column if not exists c1 text;
  alter table users add column if not exists c2 text;
  alter table users add column if not exists bio text;
  alter table users add column if not exists verify_login boolean default true;
  create table if not exists devices(user_id int, device_id text, ip text, ua text, created_at timestamptz default now(), last_seen timestamptz default now(), primary key(user_id, device_id));
  create table if not exists login_codes(user_id int primary key, code_hash text, device_id text, expires_at timestamptz, attempts int default 0, sent_at timestamptz default now());
  create table if not exists images(id text primary key, mime text not null, data bytea not null, created_at timestamptz default now());`);
}
const sign = u => jwt.sign({ id: u.id, username: u.username }, SECRET, { expiresIn: '30d' });
const auth = (req, res, next) => {
  try { req.user = jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), SECRET); next(); }
  catch { res.status(401).json({ error: 'Não autenticado' }); }
};

app.get('/', (_, res) => res.send('Lindesk server online'));

// ---- Servidores STUN/TURN (Metered) para as chamadas ----
app.get('/ice', auth, async (_, res) => {
  const E = process.env, list = [{ urls: ['stun:stun.l.google.com:19302', 'stun:stun.cloudflare.com:3478'] }];
  const get = (url, opt) => fetch(url, opt).then(r => r.ok ? r.json() : null).catch(() => null);
  // ExpressTURN (plano grátis, usuário e senha fixos)
  if (E.EXPRESSTURN_USER && E.EXPRESSTURN_PASS) {
    const h = String(E.EXPRESSTURN_HOST || 'relay1.expressturn.com').trim().replace(/^(turns?:)?\/*/i, '').replace(/[:/?].*$/, ''); // só o nome do servidor, sem porta
    list.push({ urls: [`turn:${h}:3478?transport=udp`, `turn:${h}:3478?transport=tcp`, `turns:${h}:443?transport=tcp`], username: E.EXPRESSTURN_USER, credential: E.EXPRESSTURN_PASS });
  }
  const [cf, mt] = await Promise.all([
    // Cloudflare Realtime TURN
    E.CF_TURN_KEY_ID && E.CF_TURN_TOKEN ? get(`https://rtc.live.cloudflare.com/v1/turn/keys/${E.CF_TURN_KEY_ID}/credentials/generate-ice-servers`, { method: 'POST', headers: { Authorization: `Bearer ${E.CF_TURN_TOKEN}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ ttl: 86400 }) }) : null,
    // Metered
    E.METERED_APP && E.METERED_KEY ? get(`https://${E.METERED_APP}.metered.live/api/v1/turn/credentials?apiKey=${E.METERED_KEY}`) : null
  ]);
  if (cf && cf.iceServers) list.push(...[].concat(cf.iceServers));
  if (Array.isArray(mt)) list.push(...mt);
  const okUrl = u => /^(stun|turn|turns):[^\s:/?]+(:\d{1,5})?(\?transport=(udp|tcp))?$/i.test(String(u));
  res.json(list.map(s => ({ ...s, urls: [].concat(s.urls || []).filter(okUrl) })).filter(s => s.urls.length));
});

// ---- Verificação por e-mail em dispositivo novo ----
const MAIL_ON = () => !!(process.env.MAIL_RELAY_URL || (process.env.BREVO_KEY && process.env.MAIL_FROM));
async function sendMail(to, subject, html) {
  if (process.env.MAIL_RELAY_URL) { // 1) Google Apps Script (usa o seu Gmail, sem telefone nem domínio)
    const r = await fetch(process.env.MAIL_RELAY_URL, { method: 'POST', headers: { 'content-type': 'text/plain' }, redirect: 'follow',
      body: JSON.stringify({ secret: process.env.MAIL_RELAY_SECRET || '', to, subject, html }) });
    const t = (await r.text()).trim();
    if (!r.ok || t !== 'ok') throw new Error('relay ' + r.status + ' ' + t.slice(0, 120));
    return;
  }
  const r = await fetch('https://api.brevo.com/v3/smtp/email', { method: 'POST', headers: { 'api-key': process.env.BREVO_KEY, 'content-type': 'application/json', accept: 'application/json' }, // 2) Brevo
    body: JSON.stringify({ sender: { name: process.env.MAIL_NAME || 'Lindesk', email: process.env.MAIL_FROM }, to: [{ email: to }], subject, htmlContent: html }) });
  if (!r.ok) throw new Error('brevo ' + r.status + ' ' + (await r.text()).slice(0, 200));
}
const maskEmail = e => e.replace(/^(.{2}).*(@.*)$/, (_, a, b) => a + '***' + b);
const codeHash = (code, uid) => require('crypto').createHash('sha256').update(code + ':' + uid + ':' + SECRET).digest('hex');
const devOf = req => String((req.body && req.body.device) || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
const trustDevice = (uid, dev, req) => dev ? q(`insert into devices(user_id,device_id,ip,ua) values($1,$2,$3,$4) on conflict (user_id,device_id) do update set ip=$3, ua=$4, last_seen=now()`,
  [uid, dev, req.ip || '', String(req.headers['user-agent'] || '').slice(0, 160)]) : null;
const sessionOf = u => ({ token: sign(u), user: { id: u.id, username: u.username, avatar: u.avatar, status: u.status } });

app.post('/register', async (req, res) => {
  const { username, email, password } = req.body;
  if (!username || !email || !password || password.length < 6)
    return res.status(400).json({ error: 'Preencha tudo (senha com 6+ caracteres)' });
  try {
    const hash = await bcrypt.hash(password, 10);
    const r = await q('insert into users(username,email,password_hash) values($1,$2,$3) returning id,username',
      [username.trim(), email.trim().toLowerCase(), hash]);
    await trustDevice(r.rows[0].id, devOf(req), req);
    res.json({ token: sign(r.rows[0]), user: r.rows[0] });
  } catch (e) {
    res.status(409).json({ error: 'Usuário ou e-mail já existe' });
  }
});

app.post('/login', async (req, res) => {
  const { email, password } = req.body;
  const u = (await q('select * from users where email=$1', [(email || '').trim().toLowerCase()])).rows[0];
  if (!u || !(await bcrypt.compare(password || '', u.password_hash)))
    return res.status(401).json({ error: 'E-mail ou senha incorretos' });
  const dev = devOf(req);
  if (MAIL_ON() && u.verify_login !== false) {
    if (!dev) return res.status(426).json({ error: 'Atualize o Lindesk para entrar na sua conta.' });
    const ds = (await q('select device_id, ip from devices where user_id=$1', [u.id])).rows, known = ds.find(d => d.device_id === dev);
    // conta sem nenhum dispositivo ainda: confia neste (contas antigas); senão, dispositivo desconhecido (ou IP novo, se VERIFY_NEW_IP=1) pede código
    if (ds.length && (!known || (process.env.VERIFY_NEW_IP === '1' && known.ip !== req.ip))) {
      const last = (await q('select sent_at from login_codes where user_id=$1', [u.id])).rows[0];
      if (last && Date.now() - new Date(last.sent_at).getTime() < 60000) return res.status(429).json({ error: 'Aguarde 1 minuto para pedir outro código.' });
      const code = String(require('crypto').randomInt(0, 1000000)).padStart(6, '0');
      await q(`insert into login_codes(user_id,code_hash,device_id,expires_at,attempts,sent_at) values($1,$2,$3,now()+interval '10 minutes',0,now())
        on conflict (user_id) do update set code_hash=$2, device_id=$3, expires_at=now()+interval '10 minutes', attempts=0, sent_at=now()`, [u.id, codeHash(code, u.id), dev]);
      const html = `<div style="font-family:Arial,sans-serif;max-width:420px;margin:auto"><h2 style="color:#009c3b">Lindesk</h2><p>Alguém tentou entrar na sua conta em um dispositivo novo (IP ${req.ip || '?'}). Se foi você, use este código:</p><p style="font-size:34px;letter-spacing:8px;font-weight:bold">${code}</p><p>Ele vale por 10 minutos. Se não foi você, ignore este e-mail e troque sua senha.</p></div>`;
      try { await sendMail(u.email, 'Seu código de verificação do Lindesk', html); }
      catch (e) { console.log('[email]', e.message); return res.status(502).json({ error: 'Não consegui enviar o e-mail agora. Tente de novo em instantes.' }); }
      return res.json({ verify: true, email: maskEmail(u.email) });
    }
  }
  await trustDevice(u.id, dev, req);
  res.json(sessionOf(u));
});
app.post('/login/verify', async (req, res) => {
  const dev = devOf(req), u = (await q('select * from users where email=$1', [String(req.body.email || '').trim().toLowerCase()])).rows[0];
  const c = u && (await q('select * from login_codes where user_id=$1', [u.id])).rows[0];
  if (!c || c.device_id !== dev || new Date(c.expires_at) < new Date()) return res.status(400).json({ error: 'Código expirado. Entre de novo para receber outro.' });
  if (c.attempts >= 5) { await q('delete from login_codes where user_id=$1', [u.id]); return res.status(429).json({ error: 'Muitas tentativas. Entre de novo para receber outro código.' }); }
  const ok = require('crypto').timingSafeEqual(Buffer.from(codeHash(String(req.body.code || '').trim(), u.id)), Buffer.from(c.code_hash));
  if (!ok) { await q('update login_codes set attempts=attempts+1 where user_id=$1', [u.id]); return res.status(400).json({ error: 'Código incorreto.' }); }
  await q('delete from login_codes where user_id=$1', [u.id]); await trustDevice(u.id, dev, req);
  res.json(sessionOf(u));
});
app.get('/security', auth, async (req, res) => {
  const u = (await q('select verify_login from users where id=$1', [req.user.id])).rows[0] || {};
  const d = (await q('select device_id id, ip, ua, last_seen from devices where user_id=$1 order by last_seen desc', [req.user.id])).rows;
  res.json({ mail: MAIL_ON(), verify_login: u.verify_login !== false, devices: d });
});
app.post('/security', auth, async (req, res) => { await q('update users set verify_login=$1 where id=$2', [!!req.body.verify_login, req.user.id]); res.json({ ok: true }); });
app.post('/devices/remove', auth, async (req, res) => { await q('delete from devices where user_id=$1 and device_id=$2', [req.user.id, String(req.body.device || '')]); res.json({ ok: true }); });

const uids = c => c.name.split(':').slice(1).map(Number);
const roleOf = async (uid, gid) => {
  const g = (await q('select owner_id from chat_groups where id=$1', [gid])).rows[0]; if (!g) return null;
  if (g.owner_id === uid) return 'owner';
  const m = (await q('select role from members where group_id=$1 and user_id=$2', [gid, uid])).rows[0]; return m ? (m.role || 'member') : null;
};
const isAdm = r => r === 'owner' || r === 'admin';
async function access(uid, cid) {
  const c = (await q('select * from channels where id=$1', [cid])).rows[0]; if (!c) return null;
  if (c.type === 'dm') return uids(c).includes(uid) ? c : null;
  const r = await roleOf(uid, c.group_id); if (!r) return null;
  c.admin = isAdm(r); return c.perm_view === 'admin' && !c.admin ? null : c;
}
const ping = (...ids) => ids.forEach(i => io.to('u' + i).emit('friends:update'));
const areFriends = async (a, b) => (await q(`select 1 from friendships where status='ok' and ((a=$1 and b=$2) or (a=$2 and b=$1))`, [a, b])).rowCount > 0;

// ---- Grupos e canais ----
app.get('/groups', auth, async (req, res) => {
  res.json((await q(`select g.id,g.name,g.code,g.owner_id,g.avatar,m.role from chat_groups g join members m on m.group_id=g.id where m.user_id=$1 order by g.id`, [req.user.id])).rows);
});
app.post('/groups', auth, async (req, res) => {
  const code = Math.random().toString(36).slice(2, 8).toUpperCase();
  const g = (await q('insert into chat_groups(name,code,owner_id) values($1,$2,$3) returning *', [req.body.name, code, req.user.id])).rows[0];
  await q('insert into members values($1,$2)', [g.id, req.user.id]);
  await q(`insert into channels(group_id,name,type) values($1,'geral','text'),($1,'Sala de voz','voice')`, [g.id]);
  res.json(g);
});
app.post('/groups/join', auth, async (req, res) => {
  const g = (await q('select * from chat_groups where code=$1', [(req.body.code || '').toUpperCase()])).rows[0];
  if (!g) return res.status(404).json({ error: 'Código inválido' });
  await q('insert into members values($1,$2) on conflict do nothing', [g.id, req.user.id]);
  res.json(g);
});
app.get('/groups/:id/channels', auth, async (req, res) => {
  const role = await roleOf(req.user.id, req.params.id);
  if (!role) return res.status(403).json({ error: 'Sem acesso' });
  const sel = 'select id,name,type,perm_view,perm_write from channels where group_id=$1 order by id';
  let r = await q(sel, [req.params.id]);
  if (!r.rowCount) { await q(`insert into channels(group_id,name,type) values($1,'geral','text'),($1,'Sala de voz','voice')`, [req.params.id]); r = await q(sel, [req.params.id]); }
  res.json(r.rows.filter(c => c.perm_view !== 'admin' || isAdm(role)));
});
app.post('/groups/:id/channels', auth, async (req, res) => {
  if (!isAdm(await roleOf(req.user.id, req.params.id))) return res.status(403).json({ error: 'Só admins criam canais' });
  const type = req.body.type === 'voice' ? 'voice' : 'text';
  res.json((await q('insert into channels(group_id,name,type) values($1,$2,$3) returning id,name,type', [req.params.id, req.body.name, type])).rows[0]);
});
// últimas 50 mensagens; a foto de cada pessoa vai só na primeira mensagem dela (antes ia em todas e deixava a resposta enorme)
async function chatRows(cid, pinnedOnly) {
  const rows = (await q(`select m.id,m.username,m.text,m.created_at,m.edited,m.pinned,m.reply_to,m.fwd,r.username as reply_user,left(r.text,120) as reply_text
    from messages m left join messages r on r.id=m.reply_to and r.channel_id=m.channel_id where m.channel_id=$1 ${pinnedOnly ? 'and m.pinned' : ''} order by m.id desc limit 50`, [cid])).rows.reverse();
  const names = [...new Set(rows.map(r => r.username))];
  const map = new Map(names.length ? (await q('select username,avatar from users where username = any($1)', [names])).rows.map(a => [a.username, a.avatar]) : []);
  const seen = new Set();
  return rows.map(r => { const first = !seen.has(r.username); seen.add(r.username); return { ...r, avatar: first ? (map.get(r.username) || null) : null }; });
}
app.get('/channels/:id/messages', auth, async (req, res) => {
  const [c, rows] = await Promise.all([access(req.user.id, req.params.id), chatRows(req.params.id)]);
  if (!c) return res.status(403).json({ error: 'Sem acesso' });
  res.json(rows);
});
app.get('/channels/:id/pins', auth, async (req, res) => {
  const [c, rows] = await Promise.all([access(req.user.id, req.params.id), chatRows(req.params.id, true)]);
  if (!c) return res.status(403).json({ error: 'Sem acesso' });
  res.json(rows);
});
app.get('/dm/:uid/messages', auth, async (req, res) => { // abre a conversa e já devolve as mensagens (uma ida ao servidor só)
  const o = +req.params.uid, me = req.user.id, name = `dm:${Math.min(me, o)}:${Math.max(me, o)}`;
  const [ok, ch] = await Promise.all([areFriends(me, o), q('select id from channels where name=$1', [name])]);
  if (!ok) return res.status(403).json({ error: 'Vocês não são amigos' });
  const c = ch.rows[0] || (await q(`insert into channels(name,type) values($1,'dm') returning id`, [name])).rows[0];
  res.json({ id: c.id, messages: await chatRows(c.id) });
});

// ---- Amigos e mensagens diretas ----
app.get('/friends', auth, async (req, res) => {
  const id = req.user.id;
  const r = (await q(`select f.a,f.b,f.status,u.id uid,u.username,u.avatar from friendships f join users u on u.id=(case when f.a=$1 then f.b else f.a end) where f.a=$1 or f.b=$1`, [id])).rows;
  const pick = fn => r.filter(fn).map(x => ({ id: x.uid, username: x.username, avatar: x.avatar, status: presenceOf(x.uid) }));
  res.json({ friends: pick(x => x.status === 'ok'), incoming: pick(x => x.status === 'pending' && x.b === id), outgoing: pick(x => x.status === 'pending' && x.a === id) });
});
app.post('/friends/request', auth, async (req, res) => {
  const u = (await q('select id from users where lower(username)=lower($1)', [req.body.username || ''])).rows[0];
  if (!u || u.id === req.user.id) return res.status(404).json({ error: 'Usuário não encontrado' });
  const rev = await q(`update friendships set status='ok' where a=$1 and b=$2`, [u.id, req.user.id]);
  if (!rev.rowCount) await q(`insert into friendships values($1,$2,'pending') on conflict do nothing`, [req.user.id, u.id]);
  ping(req.user.id, u.id); io.to('u' + u.id).emit('notify', { kind: rev.rowCount ? 'friendok' : 'friend', username: req.user.username }); res.json({ ok: true });
});
app.post('/friends/accept', auth, async (req, res) => {
  await q(`update friendships set status='ok' where a=$1 and b=$2`, [req.body.id, req.user.id]); ping(req.user.id, req.body.id); io.to('u' + req.body.id).emit('notify', { kind: 'friendok', username: req.user.username }); res.json({ ok: true });
});
app.post('/friends/remove', auth, async (req, res) => {
  await q('delete from friendships where (a=$1 and b=$2) or (a=$2 and b=$1)', [req.user.id, req.body.id]); ping(req.user.id, req.body.id); res.json({ ok: true });
});
app.get('/dm/:uid', auth, async (req, res) => {
  const o = +req.params.uid;
  if (!(await areFriends(req.user.id, o))) return res.status(403).json({ error: 'Vocês não são amigos' });
  const name = `dm:${Math.min(req.user.id, o)}:${Math.max(req.user.id, o)}`;
  let c = (await q('select id from channels where name=$1', [name])).rows[0];
  if (!c) c = (await q(`insert into channels(name,type) values($1,'dm') returning id`, [name])).rows[0];
  res.json({ id: c.id });
});

async function deleteGroup(gid) {
  await q('delete from messages where channel_id in (select id from channels where group_id=$1)', [gid]);
  await q('delete from channels where group_id=$1', [gid]); await q('delete from members where group_id=$1', [gid]); await q('delete from chat_groups where id=$1', [gid]);
  io.to('grp' + gid).emit('group:deleted', +gid);
}
const changed = gid => io.to('grp' + gid).emit('group:changed', +gid);
app.post('/groups/:id/leave', auth, async (req, res) => {
  const r = await roleOf(req.user.id, req.params.id);
  if (!r) return res.status(404).json({ error: 'Você não está neste grupo' });
  if (r === 'owner') return res.status(400).json({ error: 'O dono não pode sair do próprio grupo. Apague o grupo se quiser encerrá-lo.' });
  await q('delete from members where group_id=$1 and user_id=$2', [req.params.id, req.user.id]);
  io.in('u' + req.user.id).emit('group:left', +req.params.id); io.in('u' + req.user.id).socketsLeave('grp' + req.params.id);
  changed(req.params.id); res.json({ ok: true });
});
app.delete('/groups/:id', auth, async (req, res) => {
  if ((await roleOf(req.user.id, req.params.id)) !== 'owner') return res.status(403).json({ error: 'Só o dono apaga o grupo' });
  await deleteGroup(req.params.id); res.json({ ok: true });
});
app.post('/groups/:id/avatar', auth, async (req, res) => {
  if (!isAdm(await roleOf(req.user.id, req.params.id))) return res.status(403).json({ error: 'Só admins mudam a foto' });
  const a = req.body.avatar; if (!a || !a.startsWith('data:image/') || a.length > 200000) return res.status(400).json({ error: 'Imagem inválida ou muito grande' });
  await q('update chat_groups set avatar=$1 where id=$2', [a, req.params.id]); changed(req.params.id); res.json({ ok: true });
});
app.get('/groups/:id/members', auth, async (req, res) => {
  if (!(await roleOf(req.user.id, req.params.id))) return res.status(403).json({ error: 'Sem acesso' });
  res.json((await q('select u.id,u.username,u.avatar,m.role from members m join users u on u.id=m.user_id where m.group_id=$1 order by u.username', [req.params.id])).rows);
});
app.post('/groups/:id/members/:uid/role', auth, async (req, res) => {
  if ((await roleOf(req.user.id, req.params.id)) !== 'owner') return res.status(403).json({ error: 'Só o dono muda cargos' });
  await q('update members set role=$1 where group_id=$2 and user_id=$3', [req.body.role === 'admin' ? 'admin' : 'member', req.params.id, req.params.uid]); changed(req.params.id); res.json({ ok: true });
});
app.post('/channels/:id/perms', auth, async (req, res) => {
  const c = (await q('select * from channels where id=$1', [req.params.id])).rows[0];
  if (!c || c.type === 'dm' || !isAdm(await roleOf(req.user.id, c.group_id))) return res.status(403).json({ error: 'Sem permissão' });
  if (!['perm_view', 'perm_write'].includes(req.body.field)) return res.status(400).json({ error: 'Campo inválido' });
  await q(`update channels set ${req.body.field}=$1 where id=$2`, [req.body.value === 'admin' ? 'admin' : 'all', c.id]); changed(c.group_id); res.json({ ok: true });
});
app.delete('/me', auth, async (req, res) => {
  const u = (await q('select * from users where id=$1', [req.user.id])).rows[0];
  if (!u || !(await bcrypt.compare(req.body.password || '', u.password_hash))) return res.status(401).json({ error: 'Senha incorreta' });
  for (const g of (await q('select id from chat_groups where owner_id=$1', [u.id])).rows) await deleteGroup(g.id);
  const dm = `select id from channels where type='dm' and (name like $1 or name like $2)`, p = [`dm:${u.id}:%`, `dm:%:${u.id}`];
  await q(`delete from messages where channel_id in (${dm})`, p); await q(`delete from channels where id in (${dm})`, p);
  await q('delete from members where user_id=$1', [u.id]); await q('delete from friendships where a=$1 or b=$1', [u.id]);
  await q('delete from messages where username=$1', [u.username]); await q('delete from users where id=$1', [u.id]);
  io.in('u' + u.id).disconnectSockets(true); res.json({ ok: true });
});
// ---- Presença (online / não perturbe / offline) ----
const statusMap = new Map(), gameMap = new Map();
function presenceOf(uid) {
  const room = io.sockets.adapter.rooms.get('u' + uid), s = statusMap.get(uid) || 'online';
  return !room || !room.size || s === 'offline' ? 'offline' : s;
}
async function broadcast(uid) {
  const st = presenceOf(uid);
  const r = await q(`select case when a=$1 then b else a end fid from friendships where status='ok' and (a=$1 or b=$1)`, [uid]);
  [...r.rows.map(x => x.fid), uid].forEach(f => io.to('u' + f).emit('presence', { id: uid, status: st, game: st === 'offline' ? null : (gameMap.get(uid) || null) }));
}
app.get('/me', auth, async (req, res) => {
  const u = (await q('select id,username,avatar,status from users where id=$1', [req.user.id])).rows[0];
  if (!u) return res.status(401).json({ error: 'Não autenticado' }); res.json({ ...u, token: sign(u) });
});
app.post('/me/status', auth, async (req, res) => {
  const s = ['online', 'dnd', 'offline'].includes(req.body.status) ? req.body.status : 'online';
  await q('update users set status=$1 where id=$2', [s, req.user.id]); statusMap.set(req.user.id, s); broadcast(req.user.id); res.json({ ok: true });
});
app.post('/me/avatar', auth, async (req, res) => {
  const a = req.body.avatar;
  if (!a || !a.startsWith('data:image/') || a.length > 200000) return res.status(400).json({ error: 'Imagem inválida ou muito grande' });
  await q('update users set avatar=$1 where id=$2', [a, req.user.id]); res.json({ ok: true });
});
// ---- Perfil, banner e imagens ----
const crypto = require('crypto');
const MIMES = ['image/png', 'image/jpeg', 'image/gif', 'image/webp'];
app.post('/upload', auth, async (req, res) => {
  const m = /^data:(image\/[a-z]+);base64,([A-Za-z0-9+/=]+)$/.exec(req.body.data || '');
  if (!m || !MIMES.includes(m[1])) return res.status(400).json({ error: 'Imagem inválida' });
  const buf = Buffer.from(m[2], 'base64');
  if (!buf.length || buf.length > 4 * 1024 * 1024) return res.status(400).json({ error: 'Imagem muito grande (máx. 4 MB)' });
  const id = crypto.randomBytes(12).toString('hex');
  await q('insert into images(id,mime,data) values($1,$2,$3)', [id, m[1], buf]);
  res.json({ id });
});
app.get('/img/:id', async (req, res) => {
  if (!/^[0-9a-f]{16,32}$/.test(req.params.id)) return res.sendStatus(404);
  const r = (await q('select mime,data from images where id=$1', [req.params.id])).rows[0];
  if (!r) return res.sendStatus(404);
  res.set({ 'Content-Type': r.mime, 'Cache-Control': 'public, max-age=31536000, immutable', 'X-Content-Type-Options': 'nosniff' }).send(r.data);
});
app.get('/profile/:username', auth, async (req, res) => {
  const u = (await q('select id,username,avatar,banner,c1,c2,bio from users where lower(username)=lower($1)', [req.params.username])).rows[0];
  if (!u) return res.status(404).json({ error: 'Usuário não encontrado' });
  const st = presenceOf(u.id);
  res.json({ ...u, status: st, game: st === 'offline' ? null : (gameMap.get(u.id) || null) });
});
const HEX = /^#[0-9a-fA-F]{6}$/;
app.post('/me/profile', auth, async (req, res) => {
  const { banner, c1, c2, bio } = req.body;
  if (banner && !(/^[0-9a-f]{16,32}$/.test(banner) && (await q('select 1 from images where id=$1', [banner])).rowCount)) return res.status(400).json({ error: 'Banner inválido' });
  if ((c1 && !HEX.test(c1)) || (c2 && !HEX.test(c2))) return res.status(400).json({ error: 'Cor inválida' });
  await q('update users set banner=$1,c1=$2,c2=$3,bio=$4 where id=$5', [banner || null, c1 || null, c2 || null, String(bio || '').slice(0, 190), req.user.id]);
  res.json({ ok: true });
});
async function voiceUsers(cid) {
  const n = [...(io.sockets.adapter.rooms.get('v' + cid) || [])].map(id => io.sockets.sockets.get(id).user.username);
  return n.length ? (await q('select username,avatar from users where username=any($1)', [n])).rows : [];
}
async function pushVoice(cid) {
  const c = (await q('select * from channels where id=$1', [cid])).rows[0];
  if (c && c.type !== 'dm') io.to('grp' + c.group_id).emit('voice:users', { cid: +cid, users: await voiceUsers(cid) });
}

// ---- Tempo real: chat + sinalização WebRTC ----
io.use((s, next) => {
  try { s.user = jwt.verify(s.handshake.auth.token, SECRET); next(); } catch { next(new Error('auth')); }
});
io.on('connection', socket => {
  const uid = socket.user.id; socket.join('u' + uid);
  q('select status from users where id=$1', [uid]).then(r => { statusMap.set(uid, (r.rows[0] && r.rows[0].status) || 'online'); broadcast(uid); });
  socket.on('disconnect', () => { if (presenceOf(uid) === 'offline') gameMap.delete(uid); broadcast(uid); });
  socket.on('game:set', g => { const n = typeof g === 'string' ? g.replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, 40) : ''; if (n) gameMap.set(uid, n); else gameMap.delete(uid); broadcast(uid); });
  q('select group_id from members where user_id=$1', [uid]).then(r => r.rows.forEach(x => socket.join('grp' + x.group_id)));
  socket.on('chat:join', async cid => { if (await access(uid, cid)) socket.join('c' + cid); });
  socket.on('chat:send', async ({ cid, text, reply_to, fwd }) => {
    text = typeof text === 'string' ? text : '';
    const c = text && text.length <= 4000 && await access(uid, cid); if (!c) return;
    if (c.type === 'text' && c.perm_write === 'admin' && !c.admin) return socket.emit('chat:denied');
    const rp = reply_to ? (await q('select id,username,left(text,120) as text from messages where id=$1 and channel_id=$2', [+reply_to || 0, cid])).rows[0] || null : null;
    const fw = typeof fwd === 'string' ? fwd.replace(/[\u0000-\u001f<>]/g, '').slice(0, 40) || null : null;
    const mid = (await q('insert into messages(channel_id,username,text,reply_to,fwd) values($1,$2,$3,$4,$5) returning id', [cid, socket.user.username, text, rp ? rp.id : null, fw])).rows[0].id;
    const av = (await q('select avatar from users where id=$1', [uid])).rows[0];
    io.to('c' + cid).emit('chat:msg', { cid, id: mid, username: socket.user.username, text, created_at: new Date(), avatar: av && av.avatar, reply_to: rp ? rp.id : null, reply_user: rp ? rp.username : null, reply_text: rp ? rp.text : null, fwd: fw });
    if (c.type === 'dm') { const o = uids(c).find(x => x !== uid); io.to('u' + o).emit('notify', { kind: 'dm', cid, username: socket.user.username, text: /^\[img:[0-9a-f]+\]$/.test(text) ? '📷 Imagem' : text.slice(0, 120) }); }
  });
  // ---- editar, apagar e fixar mensagens ----
  const reply = ack => r => typeof ack === 'function' && ack(r);
  socket.on('chat:edit', async ({ cid, id, text } = {}, ack) => {
    const done = reply(ack); text = typeof text === 'string' ? text.trim() : '';
    if (!text || text.length > 4000 || /^\[img:/.test(text)) return done({ error: 'Texto inválido' });
    if (!(await access(uid, cid))) return done({ error: 'Sem acesso' });
    const r = await q(`update messages set text=$1, edited=true where id=$2 and channel_id=$3 and username=$4 and text not like '[img:%' returning id`, [text, +id || 0, cid, socket.user.username]);
    if (!r.rowCount) return done({ error: 'Não foi possível editar' });
    io.to('c' + cid).emit('chat:edited', { cid, id: +id, text }); done({ ok: true });
  });
  socket.on('chat:delete', async ({ cid, id } = {}, ack) => {
    const done = reply(ack), c = await access(uid, cid); if (!c) return done({ error: 'Sem acesso' });
    let r = await q('delete from messages where id=$1 and channel_id=$2 and username=$3 returning id', [+id || 0, cid, socket.user.username]);
    if (!r.rowCount && c.type !== 'dm' && c.admin) r = await q('delete from messages where id=$1 and channel_id=$2 returning id', [+id || 0, cid]);
    if (!r.rowCount) return done({ error: 'Sem permissão para apagar' });
    io.to('c' + cid).emit('chat:deleted', { cid, id: +id }); done({ ok: true });
  });
  socket.on('chat:pin', async ({ cid, id, pinned } = {}, ack) => {
    const done = reply(ack), c = await access(uid, cid); if (!c) return done({ error: 'Sem acesso' });
    if (c.type !== 'dm' && !c.admin) return done({ error: 'Só administradores fixam mensagens aqui' });
    const r = await q('update messages set pinned=$1 where id=$2 and channel_id=$3 returning id', [!!pinned, +id || 0, cid]);
    if (!r.rowCount) return done({ error: 'Mensagem não encontrada' });
    io.to('c' + cid).emit('chat:pinned', { cid, id: +id, pinned: !!pinned }); done({ ok: true });
  });
  socket.on('voice:query', async gid => {
    if (!(await q('select 1 from members where group_id=$1 and user_id=$2', [gid, uid])).rowCount) return;
    socket.join('grp' + gid);
    for (const c of (await q(`select id from channels where group_id=$1 and type='voice'`, [gid])).rows) socket.emit('voice:users', { cid: c.id, users: await voiceUsers(c.id) });
  });
  socket.on('voice:join', async cid => {
    const c = await access(uid, cid); if (!c) return;
    const room = 'v' + cid;
    const others = [...(io.sockets.adapter.rooms.get(room) || [])].map(id => ({ id, username: io.sockets.sockets.get(id).user.username }));
    socket.voiceRoom = room; socket.voiceCid = cid; socket.join(room); socket.emit('voice:peers', others); pushVoice(cid); socket.to(room).emit('voice:joined', { username: socket.user.username });
    if (c.type === 'dm' && !others.length) { const o = uids(c).find(x => x !== uid); socket.ringTo = o; io.to('u' + o).emit('call:ring', { username: socket.user.username, cid }); }
  });
  socket.on('voice:signal', ({ to, data }) => io.to(to).emit('voice:signal', { from: socket.id, username: socket.user.username, data }));
  const leave = () => {
    if (!socket.voiceRoom) return;
    socket.to(socket.voiceRoom).emit('voice:left', socket.id); socket.leave(socket.voiceRoom);
    const cid = socket.voiceCid; socket.voiceRoom = null; pushVoice(cid);
    if (socket.ringTo) { io.to('u' + socket.ringTo).emit('call:cancel'); socket.ringTo = null; }
  };
  socket.on('voice:leave', leave); socket.on('disconnect', leave);
});

init().then(() => server.listen(process.env.PORT || 3000, () => console.log('Lindesk server rodando')));