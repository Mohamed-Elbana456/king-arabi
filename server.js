'use strict';
/*
  سَنتر — نظام إدارة سنتر تعليمي (نسخة 1)
  Node + Postgres. كل البيانات في قاعدة بيانات حقيقية (DATABASE_URL).
*/
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');

const PORT = Number(process.env.PORT || 3000);
const CONN = process.env.DATABASE_URL || '';
const COOKIE = 'sanater_sid';
const PUBLIC = __dirname;
const ALLOWED = { '/index.html': 'text/html; charset=utf-8', '/favicon.svg': 'image/svg+xml' };

const GRADES = ['أولى إعدادي', 'تانية إعدادي', 'ثالثة إعدادي', 'أولى ثانوي', 'تانية ثانوي', 'ثالثة ثانوي'];
const DEFAULT_FEE = 300;
const MONTHS = ['يناير', 'فبراير', 'مارس', 'أبريل', 'مايو', 'يونيو', 'يوليو', 'أغسطس', 'سبتمبر', 'أكتوبر', 'نوفمبر', 'ديسمبر'];

const pool = CONN
  ? new Pool({
      connectionString: CONN,
      ssl: /localhost|127\.0\.0\.1/.test(CONN) ? false : { rejectUnauthorized: false },
      max: 4,
      idleTimeoutMillis: 20000,
      connectionTimeoutMillis: 15000,
    })
  : null;

// A managed Postgres (Neon) closes idle connections when its compute sleeps.
// Without this handler an idle client error would take the whole app down.
if (pool) pool.on('error', (err) => console.error('pg idle client error:', err && err.message));

/* ---------------- helpers ---------------- */
const nid = (p) => p + '_' + crypto.randomBytes(9).toString('base64url');
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

function hashPass(pw, salt) {
  const s = salt || crypto.randomBytes(16).toString('hex');
  const h = crypto.scryptSync(pw, s, 64).toString('hex');
  return 'scrypt$' + s + '$' + h;
}
function checkPass(pw, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 3) return false;
  const h = crypto.scryptSync(pw, parts[1], 64).toString('hex');
  const a = Buffer.from(h);
  const b = Buffer.from(parts[2]);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function monthLabel(m) {
  const n = parseInt(String(m).split('-')[1], 10);
  return MONTHS[(n || 1) - 1] || m;
}
function todayISO() {
  const d = new Date();
  return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
}

function sendJSON(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > 2 * 1024 * 1024) { reject(new Error('too large')); req.destroy(); return; }
      raw += c;
    });
    req.on('end', () => {
      if (!raw) return resolve({});
      try { resolve(JSON.parse(raw)); } catch (e) { reject(new Error('bad json')); }
    });
    req.on('error', reject);
  });
}
function cookies(req) {
  const out = {};
  String(req.headers.cookie || '').split(';').forEach((p) => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}
function tokenOf(req) {
  const auth = String(req.headers.authorization || '');
  if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
  return cookies(req)[COOKIE] || '';
}
function setCookie(res, token, maxAge) {
  res.setHeader('Set-Cookie', COOKIE + '=' + token + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=' + maxAge);
}

/* ---------------- schema ---------------- */
async function migrate() {
  if (!pool) return;
  const stmts = [
    `create table if not exists centers (
      id text primary key,
      name text not null,
      created_at timestamptz not null default now()
    )`,
    `create table if not exists users (
      id text primary key,
      center_id text not null references centers(id) on delete cascade,
      email text not null unique,
      pass text not null,
      name text,
      created_at timestamptz not null default now()
    )`,
    `create table if not exists sessions (
      id text primary key,
      user_id text not null references users(id) on delete cascade,
      expires_at timestamptz not null,
      created_at timestamptz not null default now()
    )`,
    `create table if not exists groups (
      id text primary key,
      center_id text not null references centers(id) on delete cascade,
      name text not null,
      grade text,
      fee integer not null default 0,
      sort integer not null default 0,
      created_at timestamptz not null default now()
    )`,
    `create table if not exists students (
      id text primary key,
      center_id text not null references centers(id) on delete cascade,
      group_id text references groups(id) on delete set null,
      name text not null,
      phone text,
      guardian_phone text,
      fee integer,
      active boolean not null default true,
      created_at timestamptz not null default now()
    )`,
    `create table if not exists attendance_sessions (
      id text primary key,
      center_id text not null references centers(id) on delete cascade,
      group_id text not null references groups(id) on delete cascade,
      day date not null,
      note text,
      created_at timestamptz not null default now(),
      unique (group_id, day)
    )`,
    `create table if not exists attendance (
      id text primary key,
      center_id text not null references centers(id) on delete cascade,
      session_id text not null references attendance_sessions(id) on delete cascade,
      student_id text not null references students(id) on delete cascade,
      status text not null,
      unique (session_id, student_id)
    )`,
    `create table if not exists payments (
      id text primary key,
      center_id text not null references centers(id) on delete cascade,
      student_id text not null references students(id) on delete cascade,
      month text not null,
      amount integer not null default 0,
      paid_at timestamptz,
      method text,
      unique (student_id, month)
    )`,
    `create index if not exists students_center on students(center_id)`,
    `create index if not exists groups_center on groups(center_id)`,
    `create index if not exists att_center_day on attendance_sessions(center_id, day)`,
    `create index if not exists pay_center_month on payments(center_id, month)`,
    `create index if not exists sessions_user on sessions(user_id)`,
  ];
  for (const s of stmts) await pool.query(s);
}

/* ---------------- auth ---------------- */
async function makeSession(userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  const exp = new Date(Date.now() + 60 * 24 * 3600 * 1000);
  await pool.query('insert into sessions(id, user_id, expires_at) values($1,$2,$3)', [sha(token), userId, exp]);
  return token;
}
async function currentUser(req) {
  const token = tokenOf(req);
  if (!token || !pool) return null;
  const r = await pool.query(
    `select u.id, u.email, u.name, u.center_id, c.name as center_name
       from sessions s join users u on u.id = s.user_id join centers c on c.id = u.center_id
      where s.id = $1 and s.expires_at > now()`,
    [sha(token)]
  );
  return r.rows[0] || null;
}

async function defaultGroups(centerId) {
  let i = 0;
  for (const g of GRADES) {
    await pool.query('insert into groups(id, center_id, name, grade, fee, sort) values($1,$2,$3,$4,$5,$6)', [
      nid('g'), centerId, g, g, DEFAULT_FEE, i++,
    ]);
  }
}

/* ---------------- API ---------------- */
async function api(req, res, u) {
  const url = new URL(req.url, 'http://x');
  const p = url.pathname.replace(/\/+$/, '') || '/';
  const q = url.searchParams;
  const method = req.method || 'GET';

  if (p === '/api/health') {
    let db = false;
    try { await pool.query('select 1'); db = true; } catch (e) { db = false; }
    return sendJSON(res, db ? 200 : 503, { ok: db, db, time: new Date().toISOString() });
  }

  if (p === '/api/auth/signup' && method === 'POST') {
    const b = await readBody(req);
    const email = String(b.email || '').trim().toLowerCase();
    const password = String(b.password || '');
    const center = String(b.center || '').trim() || 'سنتر';
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return sendJSON(res, 400, { error: 'اكتب إيميل صحيح' });
    if (password.length < 6) return sendJSON(res, 400, { error: 'الباسورد لازم 6 حروف أو أكتر' });
    const exists = await pool.query('select 1 from users where email=$1', [email]);
    if (exists.rowCount) return sendJSON(res, 400, { error: 'الإيميل ده متسجل قبل كده' });
    const centerId = nid('c');
    const userId = nid('u');
    await pool.query('insert into centers(id, name) values($1,$2)', [centerId, center]);
    await pool.query('insert into users(id, center_id, email, pass, name) values($1,$2,$3,$4,$5)', [
      userId, centerId, email, hashPass(password), String(b.name || '').trim() || null,
    ]);
    await defaultGroups(centerId);
    const token = await makeSession(userId);
    setCookie(res, token, 60 * 24 * 3600);
    return sendJSON(res, 200, { token, center: { id: centerId, name: center }, email });
  }

  if (p === '/api/auth/login' && method === 'POST') {
    const b = await readBody(req);
    const email = String(b.email || '').trim().toLowerCase();
    const password = String(b.password || '');
    const r = await pool.query(
      'select u.id, u.pass, u.email, u.center_id, c.name as center_name from users u join centers c on c.id=u.center_id where u.email=$1',
      [email]
    );
    const row = r.rows[0];
    if (!row || !checkPass(password, row.pass)) return sendJSON(res, 401, { error: 'الإيميل أو الباسورد غلط' });
    const token = await makeSession(row.id);
    setCookie(res, token, 60 * 24 * 3600);
    return sendJSON(res, 200, { token, center: { id: row.center_id, name: row.center_name }, email: row.email });
  }

  if (p === '/api/auth/logout' && method === 'POST') {
    const t = tokenOf(req);
    if (t) await pool.query('delete from sessions where id=$1', [sha(t)]);
    res.setHeader('Set-Cookie', COOKIE + '=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0');
    return sendJSON(res, 200, { ok: true });
  }

  if (!u) return sendJSON(res, 401, { error: 'محتاج تسجل دخول' });
  const C = u.center_id;

  if (p === '/api/me') {
    const g = await pool.query('select count(*)::int as n from groups where center_id=$1', [C]);
    const s = await pool.query('select count(*)::int as n from students where center_id=$1 and active', [C]);
    return sendJSON(res, 200, {
      center: { id: C, name: u.center_name }, email: u.email,
      groups: g.rows[0].n, students: s.rows[0].n, today: todayISO(),
    });
  }

  /* ---- groups ---- */
  if (p === '/api/groups' && method === 'GET') {
    const r = await pool.query(
      `select g.id, g.name, g.grade, g.fee, g.sort,
              (select count(*)::int from students s where s.group_id=g.id and s.active) as students
         from groups g where g.center_id=$1 order by g.sort, g.created_at`,
      [C]
    );
    return sendJSON(res, 200, { groups: r.rows });
  }
  if (p === '/api/groups' && method === 'POST') {
    const b = await readBody(req);
    const name = String(b.name || '').trim();
    if (!name) return sendJSON(res, 400, { error: 'اكتب اسم المجموعة' });
    const fee = Math.max(0, parseInt(b.fee, 10) || 0);
    const r = await pool.query(
      'insert into groups(id, center_id, name, grade, fee, sort) values($1,$2,$3,$4,$5,(select coalesce(max(sort),0)+1 from groups where center_id=$2)) returning id, name, grade, fee, sort',
      [nid('g'), C, name, String(b.grade || name).trim(), fee]
    );
    return sendJSON(res, 200, { group: { ...r.rows[0], students: 0 } });
  }
  const gm = p.match(/^\/api\/groups\/([A-Za-z0-9_-]+)$/);
  if (gm && method === 'PATCH') {
    const b = await readBody(req);
    const sets = [];
    const vals = [gm[1], C];
    if (typeof b.name === 'string' && b.name.trim()) { vals.push(b.name.trim()); sets.push('name=$' + vals.length); }
    if (b.fee !== undefined) { vals.push(Math.max(0, parseInt(b.fee, 10) || 0)); sets.push('fee=$' + vals.length); }
    if (!sets.length) return sendJSON(res, 400, { error: 'مفيش حاجة تتعدل' });
    const r = await pool.query('update groups set ' + sets.join(', ') + ' where id=$1 and center_id=$2 returning id, name, fee', vals);
    if (!r.rowCount) return sendJSON(res, 404, { error: 'المجموعة مش موجودة' });
    return sendJSON(res, 200, { group: r.rows[0] });
  }

  /* ---- students ---- */
  if (p === '/api/students' && method === 'GET') {
    const term = String(q.get('q') || '').trim();
    const groupId = String(q.get('group') || '').trim();
    const like = '%' + term + '%';
    const r = await pool.query(
      `select s.id, s.name, s.phone, s.guardian_phone, s.group_id, s.fee, s.active,
              g.name as group_name, coalesce(g.fee,0) as group_fee,
              coalesce(s.fee, g.fee, 0) as fee_effective
         from students s left join groups g on g.id = s.group_id
        where s.center_id=$1 and s.active
          and ($2 = '' or s.name ilike $3 or coalesce(s.phone,'') ilike $3 or coalesce(s.guardian_phone,'') ilike $3)
          and ($4 = '' or s.group_id = $4)
        order by g.sort, s.name`,
      [C, term, like, groupId]
    );
    return sendJSON(res, 200, { students: r.rows });
  }
  if (p === '/api/students' && method === 'POST') {
    const b = await readBody(req);
    const name = String(b.name || '').trim();
    if (!name) return sendJSON(res, 400, { error: 'اكتب اسم الطالب' });
    const fee = b.fee === '' || b.fee === null || b.fee === undefined ? null : Math.max(0, parseInt(b.fee, 10) || 0);
    const r = await pool.query(
      `insert into students(id, center_id, group_id, name, phone, guardian_phone, fee)
       values($1,$2,$3,$4,$5,$6,$7) returning id, name, phone, guardian_phone, group_id, fee`,
      [nid('s'), C, b.group_id || null, name, String(b.phone || '').trim() || null, String(b.guardian_phone || '').trim() || null, fee]
    );
    return sendJSON(res, 200, { student: r.rows[0] });
  }
  const sm = p.match(/^\/api\/students\/([A-Za-z0-9_-]+)$/);
  if (sm && method === 'PATCH') {
    const b = await readBody(req);
    const sets = [];
    const vals = [sm[1], C];
    const put = (col, v) => { vals.push(v); sets.push(col + '=$' + vals.length); };
    if (typeof b.name === 'string' && b.name.trim()) put('name', b.name.trim());
    if (typeof b.phone === 'string') put('phone', b.phone.trim() || null);
    if (typeof b.guardian_phone === 'string') put('guardian_phone', b.guardian_phone.trim() || null);
    if (b.group_id !== undefined) put('group_id', b.group_id || null);
    if (b.fee !== undefined) put('fee', b.fee === '' || b.fee === null ? null : Math.max(0, parseInt(b.fee, 10) || 0));
    if (b.active !== undefined) put('active', Boolean(b.active));
    if (!sets.length) return sendJSON(res, 400, { error: 'مفيش حاجة تتعدل' });
    const r = await pool.query('update students set ' + sets.join(', ') + ' where id=$1 and center_id=$2 returning id', vals);
    if (!r.rowCount) return sendJSON(res, 404, { error: 'الطالب مش موجود' });
    return sendJSON(res, 200, { ok: true });
  }

  /* ---- attendance ---- */
  if (p === '/api/attendance' && method === 'GET') {
    const groupId = String(q.get('group') || '').trim();
    const day = String(q.get('day') || todayISO()).slice(0, 10);
    if (!groupId) return sendJSON(res, 400, { error: 'اختار المجموعة' });
    const r = await pool.query(
      `select s.id, s.name, coalesce(a.status,'') as status
         from students s
         left join attendance_sessions t on t.group_id = s.group_id and t.day = $3 and t.center_id = s.center_id
         left join attendance a on a.session_id = t.id and a.student_id = s.id
        where s.center_id=$1 and s.group_id=$2 and s.active
        order by s.name`,
      [C, groupId, day]
    );
    const has = await pool.query(
      'select id, note from attendance_sessions where center_id=$1 and group_id=$2 and day=$3',
      [C, groupId, day]
    );
    return sendJSON(res, 200, {
      day, group_id: groupId, saved: has.rowCount > 0, session_id: has.rows[0] ? has.rows[0].id : null,
      roster: r.rows,
    });
  }
  if (p === '/api/attendance' && method === 'POST') {
    const b = await readBody(req);
    const groupId = String(b.group_id || '');
    const day = String(b.day || todayISO()).slice(0, 10);
    const marks = Array.isArray(b.marks) ? b.marks : [];
    if (!groupId) return sendJSON(res, 400, { error: 'اختار المجموعة' });
    if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return sendJSON(res, 400, { error: 'التاريخ غلط' });
    const client = await pool.connect();
    try {
      await client.query('begin');
      const up = await client.query(
        `insert into attendance_sessions(id, center_id, group_id, day, note) values($1,$2,$3,$4,$5)
         on conflict (group_id, day) do update set note = excluded.note returning id`,
        [nid('t'), C, groupId, day, String(b.note || '').trim() || null]
      );
      const sessionId = up.rows[0].id;
      await client.query('delete from attendance where session_id=$1', [sessionId]);
      for (const m of marks) {
        const st = m.status === 'present' ? 'present' : 'absent';
        await client.query(
          'insert into attendance(id, center_id, session_id, student_id, status) values($1,$2,$3,$4,$5)',
          [nid('a'), C, sessionId, m.student_id, st]
        );
      }
      await client.query('commit');
      return sendJSON(res, 200, { ok: true, session_id: sessionId, saved: marks.length });
    } catch (e) {
      await client.query('rollback');
      return sendJSON(res, 400, { error: 'الحفظ فشل: ' + e.message });
    } finally {
      client.release();
    }
  }
  if (p === '/api/attendance/history' && method === 'GET') {
    const groupId = String(q.get('group') || '').trim();
    const r = await pool.query(
      `select t.id, t.day,
              (select count(*)::int from attendance a where a.session_id=t.id and a.status='present') as present,
              (select count(*)::int from attendance a where a.session_id=t.id) as marked,
              (select count(*)::int from students s where s.group_id=t.group_id and s.active) as total
         from attendance_sessions t
        where t.center_id=$1 and ($2='' or t.group_id=$2)
        order by t.day desc limit 60`,
      [C, groupId]
    );
    return sendJSON(res, 200, { sessions: r.rows });
  }

  /* ---- payments ---- */
  if (p === '/api/payments' && method === 'GET') {
    const month = String(q.get('month') || todayISO().slice(0, 7)).slice(0, 7);
    const groupId = String(q.get('group') || '').trim();
    const r = await pool.query(
      `select s.id, s.name, s.guardian_phone, s.group_id, g.name as group_name, g.sort as group_sort,
              coalesce(s.fee, g.fee, 0) as fee,
              coalesce(p.amount, 0) as paid,
              (p.paid_at is not null) as is_paid
         from students s
         left join groups g on g.id = s.group_id
         left join payments p on p.student_id = s.id and p.month = $2
        where s.center_id=$1 and s.active and ($3='' or s.group_id=$3)
        order by g.sort, s.name`,
      [C, month, groupId]
    );
    const rows = r.rows.map((x) => ({ ...x, remaining: Math.max(0, x.fee - x.paid) }));
    const total = rows.reduce((a, x) => a + x.fee, 0);
    const paid = rows.reduce((a, x) => a + x.paid, 0);
    return sendJSON(res, 200, { month, month_label: monthLabel(month), rows, totals: { total, paid, remaining: Math.max(0, total - paid) } });
  }
  if (p === '/api/payments' && method === 'POST') {
    const b = await readBody(req);
    const studentId = String(b.student_id || '');
    const month = String(b.month || todayISO().slice(0, 7)).slice(0, 7);
    if (!studentId) return sendJSON(res, 400, { error: 'اختار الطالب' });
    const own = await pool.query(
      `select s.id, coalesce(s.fee, g.fee, 0) as fee from students s left join groups g on g.id=s.group_id
        where s.id=$1 and s.center_id=$2`,
      [studentId, C]
    );
    if (!own.rowCount) return sendJSON(res, 404, { error: 'الطالب مش موجود' });
    const fee = own.rows[0].fee;
    const paid = b.paid !== false;
    const amount = paid ? Math.max(0, parseInt(b.amount, 10) >= 0 ? parseInt(b.amount, 10) : fee) : 0;
    if (paid) {
      await pool.query(
        `insert into payments(id, center_id, student_id, month, amount, paid_at, method) values($1,$2,$3,$4,$5,now(),$6)
         on conflict (student_id, month) do update set amount=excluded.amount, paid_at=now(), method=excluded.method`,
        [nid('p'), C, studentId, month, amount, String(b.method || 'كاش').slice(0, 20)]
      );
    } else {
      await pool.query('delete from payments where student_id=$1 and month=$2 and center_id=$3', [studentId, month, C]);
    }
    return sendJSON(res, 200, { ok: true, month, amount: paid ? amount : 0 });
  }

  /* ---- monthly guardian report ---- */
  if (p === '/api/report' && method === 'GET') {
    const studentId = String(q.get('student') || '');
    const month = String(q.get('month') || todayISO().slice(0, 7)).slice(0, 7);
    const r = await pool.query(
      `select s.id, s.name, s.guardian_phone, g.name as group_name, coalesce(s.fee, g.fee, 0) as fee
         from students s left join groups g on g.id=s.group_id where s.id=$1 and s.center_id=$2`,
      [studentId, C]
    );
    if (!r.rowCount) return sendJSON(res, 404, { error: 'الطالب مش موجود' });
    const st = r.rows[0];
    const att = await pool.query(
      `select count(*)::int as total,
              count(*) filter (where a.status='present')::int as present
         from attendance_sessions t
         left join attendance a on a.session_id=t.id and a.student_id=$1
        where t.center_id=$2 and t.group_id=(select group_id from students where id=$1)
          and to_char(t.day,'YYYY-MM')=$3`,
      [studentId, C, month]
    );
    const pay = await pool.query('select coalesce(amount,0) as amount, paid_at from payments where student_id=$1 and month=$2', [studentId, month]);
    const paid = pay.rowCount ? pay.rows[0].amount : 0;
    const total = att.rows[0].total;
    const present = att.rows[0].present;
    const remaining = Math.max(0, st.fee - paid);
    const lines = [
      'تقرير ' + monthLabel(month) + ' — ' + u.center_name,
      '',
      'الطالب: ' + st.name,
      st.group_name ? 'المجموعة: ' + st.group_name : '',
      'الحضور: ' + present + ' من ' + total + ' حصة',
      'الاشتراك الشهري: ' + st.fee + ' جنيه',
      'المدفوع: ' + paid + ' جنيه',
      'المتبقي: ' + remaining + ' جنيه',
      '',
      remaining === 0 ? 'الاشتراك متسدد بالكامل. شكراً ليكم.' : 'نرجو سداد المتبقي في أقرب وقت.',
    ].filter((x) => x !== '');
    return sendJSON(res, 200, {
      student: st, month, month_label: monthLabel(month),
      present, total, fee: st.fee, paid, remaining, text: lines.join('\n'),
    });
  }

  return sendJSON(res, 404, { error: 'not found' });
}

/* ---------------- static ---------------- */
const MIME = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon',
  '.webmanifest': 'application/manifest+json', '.txt': 'text/plain; charset=utf-8',
};
function serveStatic(req, res, p) {
  let rel = decodeURIComponent(p);
  if (rel === '/' || rel === '') rel = '/index.html';
  // Only the page itself is served: no source files, no package.json.
  if (!ALLOWED[rel]) rel = '/index.html';
  fs.readFile(path.join(PUBLIC, rel), (err, buf) => {
    if (err) {
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('index.html is missing from the deploy');
      return;
    }
    res.writeHead(200, { 'Content-Type': ALLOWED[rel], 'Cache-Control': 'no-cache' });
    res.end(buf);
  });
}

/* ---------------- server ---------------- */
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  try {
    if (url.pathname.startsWith('/api/')) {
      if (!pool) return sendJSON(res, 503, { error: 'قاعدة البيانات مش متوصلة (DATABASE_URL ناقص)' });
      let u = null;
      try { u = await currentUser(req); } catch (e) { u = null; }
      return await api(req, res, u);
    }
    return serveStatic(req, res, url.pathname);
  } catch (err) {
    console.error('ERR', req.method, url.pathname, err && err.message);
    if (!res.headersSent) sendJSON(res, 500, { error: 'حصل خطأ في السيرفر' });
    else res.end();
  }
});

(async () => {
  try {
    await migrate();
    console.log('schema ready');
  } catch (e) {
    console.error('migrate failed:', e.message);
  }
  server.listen(PORT, () => console.log('sanater listening on ' + PORT + (pool ? ' (db connected)' : ' (no db)')));
})();
