// blog.tmoc.qzz.io Worker — 博客加密文章后端 + 读者认证 iframe + 管理 API
// 经典 Service Worker 格式（KV / vars / secrets 以全局变量注入）

const enc = new TextEncoder();
const dec = new TextDecoder();

function cfg() {
  return {
    clientId: (typeof AUTH_GITHUB_CLIENT_ID !== 'undefined') ? AUTH_GITHUB_CLIENT_ID : '',
    clientSecret: (typeof AUTH_GITHUB_CLIENT_SECRET !== 'undefined') ? AUTH_GITHUB_CLIENT_SECRET : '',
    workerSecret: (typeof WORKER_SECRET !== 'undefined') ? WORKER_SECRET : 'dev-insecure',
    adminIds: ((typeof ADMIN_IDS !== 'undefined') ? ADMIN_IDS : 'timmoc').split(',').map(s => s.trim()).filter(Boolean),
    adminApiToken: (typeof ADMIN_API_TOKEN !== 'undefined') ? ADMIN_API_TOKEN : '',
    dev: (typeof AUTH_GITHUB_CLIENT_SECRET === 'undefined'),
    blogOrigin: 'https://blog.tmoc.qzz.io',
    contentOrigin: (typeof CONTENT_ORIGIN !== 'undefined') ? CONTENT_ORIGIN : 'https://t1mmoc.github.io',
  };
}

function cors(c) {
  return {
    'access-control-allow-origin': c.contentOrigin,
    'access-control-allow-headers': 'content-type,x-session,x-admin-token',
    'access-control-allow-methods': 'GET,POST,PUT,PATCH,DELETE,OPTIONS',
  };
}

// 生成 n 字节随机数的 base64（用于 web 后台生成加密密钥；CF Workers 提供 Web Crypto）
function randB64(n) {
  const a = new Uint8Array(n);
  crypto.getRandomValues(a);
  let s = '';
  for (let i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
  return btoa(s);
}

function json(o, status = 200, c) {
  const h = { 'content-type': 'application/json; charset=utf-8' };
  if (c) Object.assign(h, cors(c));
  return new Response(JSON.stringify(o), { status, headers: h });
}

function htmlPage(script, headers) {
  const body = '<!doctype html><html><head><meta charset="utf-8"></head><body><script>' + script + '</script></body></html>';
  const h = Object.assign({ 'content-type': 'text/html; charset=utf-8' }, headers || {});
  return new Response(body, { headers: h });
}

// ---------- session (AES-GCM，服务端密钥加密，浏览器不可解) ----------
async function deriveKey(secret) {
  const h = await crypto.subtle.digest('SHA-256', enc.encode(secret));
  return crypto.subtle.importKey('raw', h, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}
async function encSession(obj, secret) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(secret);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
  const merged = new Uint8Array(12 + ct.byteLength);
  merged.set(iv, 0);
  merged.set(new Uint8Array(ct), 12);
  let s = '';
  for (let i = 0; i < merged.length; i++) s += String.fromCharCode(merged[i]);
  return btoa(s);
}
async function decSession(blob, secret) {
  try {
    const bin = atob(blob);
    const buf = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
    const iv = buf.slice(0, 12);
    const ct = buf.slice(12);
    const key = await deriveKey(secret);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
    return JSON.parse(dec.decode(pt));
  } catch (e) {
    return null;
  }
}
async function makeSession(gid, admin) {
  const c = cfg();
  // GitHub 用户名大小写敏感存储，但对外比较统一用小写，避免 ACL 因注册大小写（Timmoc vs timmoc）不匹配
  return encSession({ github_id: String(gid).trim().toLowerCase(), is_admin: !!admin, exp: Date.now() + (admin ? 30 * 24 * 60 * 60 * 1000 : 30 * 60 * 1000) }, c.workerSecret);
}

// ---------- OAuth ----------
async function authAuthorize(request, url) {
  const c = cfg();
  const redirect = url.searchParams.get('redirect') || (c.contentOrigin + '/admin');
  const admin = url.searchParams.get('admin') === '1';
  if (c.dev) {
    return new Response(devLoginHtml(redirect, admin), { headers: { 'content-type': 'text/html; charset=utf-8' } });
  }
  const state = btoa(JSON.stringify({ redirect, admin, nonce: crypto.randomUUID() }));
  // 显式指定回调，必须与 GitHub App 登记的 Authorization callback URL 一致。
  const gh = 'https://github.com/login/oauth/authorize?' + new URLSearchParams({
    client_id: c.clientId,
    redirect_uri: c.blogOrigin + '/api/auth/callback',
    state,
    scope: 'read:user',
  }).toString();
  return Response.redirect(gh, 302);
}

async function authCallback(request, url) {
  const c = cfg();
  if (c.dev && url.searchParams.has('dev_github_id')) {
    const gid = url.searchParams.get('dev_github_id');
    const admin = url.searchParams.get('admin') === '1';
    const isAdmin = admin && c.adminIds.includes(gid);
    const session = await makeSession(gid, isAdmin);
    const target = url.searchParams.get('redirect') || (isAdmin ? c.contentOrigin + '/admin' : c.blogOrigin + '/reader');
    return finishLogin(c, session, target, admin);
  }
  const code = url.searchParams.get('code');
  const state = url.searchParams.get('state');
  if (!code || !state) return json({ error: 'missing_params' }, 400, c);
  let st;
  try { st = JSON.parse(atob(state)); } catch (e) { return json({ error: 'bad_state' }, 400, c); }
  const tokResp = await fetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'accept': 'application/json' },
    body: JSON.stringify({ client_id: c.clientId, client_secret: c.clientSecret, code }),
  });
  const tok = await tokResp.json();
  if (!tok.access_token) return json({ error: 'oauth_token_failed', raw: tok }, 401, c);
  const userResp = await fetch('https://api.github.com/user', {
    headers: { authorization: 'token ' + tok.access_token, 'user-agent': 'blog-encrypt' },
  });
  const user = await userResp.json();
  const gid = user.login;
  const isAdmin = st.admin && c.adminIds.map(a => a.toLowerCase()).includes(gid.toLowerCase());
  const session = await makeSession(gid, isAdmin);
  return finishLogin(c, session, st.redirect || (isAdmin ? c.contentOrigin + '/admin' : c.blogOrigin + '/reader'), st.admin);
}

function safeOrigin(url, c, fallback) {
  try {
    const u = new URL(url);
    if (u.origin === c.blogOrigin || u.origin === c.contentOrigin) return u.toString();
  } catch (e) {}
  return fallback;
}

// 统一：把 session 通过 ?session= 查询参数回传到目标页（目标页均为 contentOrigin 第一方）。
// 读者流程不再依赖跨域 localStorage（Chrome 存储分区下 iframe 与顶层回调的分区不通）。
function finishLogin(c, session, target, admin) {
  const ret = safeOrigin(target, c, c.contentOrigin + (admin ? '/admin' : '/'));
  const u = new URL(ret);
  u.searchParams.set('session', session);
  return Response.redirect(u.toString(), 302);
}

// ---------- unlock ----------
async function unlock(request, url) {
  const c = cfg();
  const id = url.searchParams.get('article');
  if (!id) return json({ error: 'missing_article' }, 400, c);
  const blob = request.headers.get('x-session');
  if (!blob) return json({ error: 'no_session' }, 401, c);
  const sess = await decSession(blob, c.workerSecret);
  if (!sess || sess.exp < Date.now()) return json({ error: 'bad_session' }, 401, c);
  const ip = request.headers.get('cf-connecting-ip') || '';
  if (!(await ratelimit('unlock:' + ip + ':' + id))) return json({ error: 'rate_limited' }, 429, c);
  const rec = await BLOG_KV.get('article:' + id, { type: 'json' });
  if (!rec) return json({ error: 'not_found' }, 404, c);
  const acl = (Array.isArray(rec.acl) ? rec.acl : []).map(a => String(a).trim().toLowerCase());
  if (!acl.includes(sess.github_id)) return json({ error: 'forbidden', github_id: sess.github_id }, 403, c);
  return json({ k: rec.k_article, iv: rec.iv }, 200, c);
}

async function ratelimit(key) {
  const k = 'rl:' + key;
  const cur = parseInt(await BLOG_KV.get(k) || '0', 10);
  if (cur >= 20) return false;
  await BLOG_KV.put(k, String(cur + 1), { expirationTtl: 60 });
  return true;
}

// ---------- admin ----------
async function adminAuth(request) {
  const c = cfg();
  const token = request.headers.get('x-admin-token');
  if (token && c.adminApiToken && token === c.adminApiToken) return { github_id: 'cli', is_admin: true };
  const blob = request.headers.get('x-session');
  if (!blob) return null;
  const sess = await decSession(blob, c.workerSecret);
  if (!sess || !sess.is_admin || sess.exp < Date.now()) return null;
  return sess;
}

async function adminApi(request, url) {
  const c = cfg();
  const auth = await adminAuth(request);
  if (!auth) return json({ error: 'forbidden' }, 403, c);
  const p = url.pathname;
  const method = request.method;

  if (p === '/api/admin/articles' && method === 'GET') {
    const list = await BLOG_KV.list({ prefix: 'article:' });
    const items = [];
    for (const k of list.keys) {
      const id = k.name.slice('article:'.length);
      const rec = await BLOG_KV.get(k.name, { type: 'json' });
      items.push({ id, acl: rec ? (rec.acl || []) : [] });
    }
    return json({ items }, 200, c);
  }

  if (p === '/api/admin/article' && (method === 'POST' || method === 'PUT')) {
    const b = await request.json().catch(() => null);
    if (!b || !b.id) return json({ error: 'bad_body' }, 400, c);
    if (!Array.isArray(b.acl)) b.acl = [];
    let k = b.k_article, iv = b.iv;
    const generated = (!k || !iv);
    if (generated) {
      // web 后台流程：GitHub 登录后填 id+人员，点按即由服务端生成密钥并写 KV，
      // 返回密钥 JSON 给调用方本地加密（author.mjs --key-json），无需 admin token。
      k = randB64(32);
      iv = randB64(12);
    }
    await BLOG_KV.put('article:' + b.id, JSON.stringify({ k_article: k, iv, acl: b.acl }));
    return json({ ok: true, id: b.id, k_article: k, iv, acl: b.acl, generated }, 200, c);
  }

  let m = p.match(/^\/api\/admin\/article\/([^/]+)\/acl$/);
  if (m && method === 'PATCH') {
    const id = decodeURIComponent(m[1]);
    const b = await request.json().catch(() => null);
    if (!b || !b.op || !b.github_id) return json({ error: 'bad_body' }, 400, c);
    const rec = await BLOG_KV.get('article:' + id, { type: 'json' });
    if (!rec) return json({ error: 'not_found' }, 404, c);
    rec.acl = Array.isArray(rec.acl) ? rec.acl : [];
    if (b.op === 'add' && !rec.acl.includes(b.github_id)) rec.acl.push(b.github_id);
    else if (b.op === 'remove') rec.acl = rec.acl.filter(x => x !== b.github_id);
    await BLOG_KV.put('article:' + id, JSON.stringify(rec));
    return json({ ok: true, acl: rec.acl }, 200, c);
  }

  let m2 = p.match(/^\/api\/admin\/article\/([^/]+)$/);
  if (m2 && method === 'DELETE') {
    const id = decodeURIComponent(m2[1]);
    await BLOG_KV.delete('article:' + id);
    return json({ ok: true }, 200, c);
  }

  return json({ error: 'not_found' }, 404, c);
}

// ---------- reader iframe (认证 + 取 key + postMessage) ----------
function serveReader(url) {
  const id = url.searchParams.get('article') || '';
  const ret = url.searchParams.get('redirect') ||
    ((typeof CONTENT_ORIGIN !== 'undefined' && CONTENT_ORIGIN) ? CONTENT_ORIGIN : 'https://t1mmoc.github.io');
  return new Response(readerHtml(id, ret), { headers: { 'content-type': 'text/html; charset=utf-8' } });
}

const READER_JS = (id, ret) => `
const ARTICLE = ${JSON.stringify(id)};
const RETURN = ${JSON.stringify(ret)} || document.referrer || 'https://t1mmoc.github.io';
const BLOG = 'https://blog.tmoc.qzz.io';
// 父页可能来自 t1mmoc.github.io 或 blog.tmoc.qzz.io（同一 worker 同时服务两个源），都视为可信父页
const PARENT_ORIGINS = ['https://t1mmoc.github.io', 'https://blog.tmoc.qzz.io'];
function el(html){const d=document.createElement('div');d.innerHTML=html;return d.firstChild;}
const box = document.getElementById('box');
let sess = localStorage.getItem('blog_session') || null;  // 兜底（仅顶层/ dev 直开 /reader 时有效）

// 把当前内容高度回报父页，父页据此动态调整 iframe 高度，避免滚动条/截断。
// 必须取 #box 的「真实内容高度」：documentElement.scrollHeight 在 iframe 内会等于视口高，
// 父页每轮 +4 又抬高视口，导致无限自增。这里用 box 自身高度 + body 上下 padding，
// 与 iframe 视口无关，锁定为内容真实高度，避免无限增长。
function reportHeight(){
  try {
    const cs = getComputedStyle(document.body);
    const pad = parseFloat(cs.paddingTop) + parseFloat(cs.paddingBottom);
    const h = Math.ceil(box.getBoundingClientRect().height + pad);
    if (h > 0) parent.postMessage({ type:'blog:resize', article: ARTICLE, height: h }, '*');
  } catch(e){}
}
// 父页同步站点主题（深/浅色），让 iframe 背景与正文一致
function setTheme(t){
  if(!t) return;
  document.body.className = (t === 'dark') ? 'dark' : 'light';
  reportHeight();
}

function showLogin(){
  box.innerHTML='';
  box.appendChild(el('<p>本文已加密，需登录 GitHub 解锁。</p>'));
  const a = el('<a class="btn" href="'+BLOG+'/api/auth/authorize?redirect='+encodeURIComponent(RETURN)+'&admin=0" target="_top" rel="noopener noreferrer">🔓 用 GitHub 登录解锁</a>');
  box.appendChild(a);
  reportHeight();
}
function unlockFlow(){
  if(!sess){ showLogin(); return; }
  box.innerHTML='';
  box.appendChild(el('<p>正在解锁…</p>'));
  reportHeight();
  fetch(BLOG + '/api/unlock?article=' + encodeURIComponent(ARTICLE), { headers: { 'x-session': sess } })
    .then(r=>r.json()).then(d=>{
      if(d.error){
        box.innerHTML='';
        var msg='解锁失败：'+d.error;
        if(d.github_id) msg+='（登录账号: '+d.github_id+'）';
        box.appendChild(el('<p style="color:#c00">'+msg+'</p>'));
        if(d.error==='bad_session'){ try{localStorage.removeItem('blog_session');}catch(e){} sess=null; showLogin(); }
        reportHeight();
        return;
      }
      parent.postMessage({ type:'blog:key', article: ARTICLE, k: d.k, iv: d.iv }, '*');
      box.innerHTML='';
      box.appendChild(el('<p style="color:#0a0">✅ 已解锁，正文已显示。</p>'));
      reportHeight();
    }).catch(e=>{
      box.innerHTML='';
      box.appendChild(el('<p style="color:#c00">请求出错</p>'));
      reportHeight();
    });
}
// 接收父页（博客文章页）转交的 session —— 绕过跨域 localStorage 分区
window.addEventListener('message', function(ev){
  if(!PARENT_ORIGINS.includes(ev.origin)) return;
  const d = ev.data || {};
  if(d.type === 'blog:session' && d.article === ARTICLE){ sess = d.session; unlockFlow(); }
  else if(d.type === 'blog:theme' && d.article === ARTICLE){ setTheme(d.theme); }
});
window.addEventListener('load', function(){ try{ parent.postMessage({ type:'blog:ready', article: ARTICLE }, '*'); }catch(e){} reportHeight(); });
window.addEventListener('resize', reportHeight);
if(sess){ unlockFlow(); }
else { box.appendChild(el('<p>正在检查解锁状态…</p>')); reportHeight(); setTimeout(function(){ if(!sess) showLogin(); }, 1000); }
`;

function readerHtml(id, ret) {
  // 设计要点：iframe 背景透明，透出父页（已是毛玻璃）背景；#box 做成圆角卡片。
  // 不在 iframe 内再加 backdrop-filter，避免与父页毛玻璃叠加成「双层毛玻璃」。
  const css = [
    'html,body{margin:0;background:transparent}',
    'body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;padding:14px;color:#1a1a1a;overflow:hidden;-webkit-text-size-adjust:100%}',
    '#box{border-radius:12px;background:rgba(255,255,255,.72);border:1px solid rgba(0,0,0,.10);box-shadow:0 2px 10px rgba(0,0,0,.08);padding:16px}',
    'p{margin:0 0 10px}p:last-child{margin-bottom:0}',
    'a.btn{display:inline-block;padding:9px 16px;cursor:pointer;background:#24292f;color:#fff;text-decoration:none;border-radius:8px;font-size:14px;line-height:1.4;border:1px solid transparent}',
    'a.btn:hover{opacity:.92}',
    'body.dark{color:#e6e6e6}',
    'body.dark #box{background:rgba(40,42,46,.72);border:1px solid rgba(255,255,255,.12);box-shadow:0 2px 10px rgba(0,0,0,.35)}',
    '@media (prefers-color-scheme: dark){',
    '  body:not(.light){color:#e6e6e6}',
    '  body:not(.light) #box{background:rgba(40,42,46,.72);border:1px solid rgba(255,255,255,.12);box-shadow:0 2px 10px rgba(0,0,0,.35)}',
    '}'
  ].join('');
  return '<!doctype html><html><head><meta charset="utf-8"><meta name="color-scheme" content="light dark"><title>解锁</title><style>' + css + '</style></head><body><div id="box"></div><script>' + READER_JS(id, ret) + '</script></body></html>';
}

function devLoginHtml(redirect, admin) {
  return '<!doctype html><html><head><meta charset="utf-8"><title>DEV 登录</title></head><body style="font-family:system-ui;padding:20px">' +
    '<h3>DEV MODE（未配置 GitHub OAuth Secret）</h3>' +
    '<form method="get" action="/api/auth/callback">' +
    '<input type="hidden" name="admin" value="' + (admin ? '1' : '0') + '">' +
    '<input type="hidden" name="redirect" value="' + escapeHtml(redirect) + '">' +
    '<p>GitHub 用户名：<input name="dev_github_id" placeholder="timmoc" value="timmoc"></p>' +
    '<button type="submit">登录（dev）</button></form></body></html>';
}
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, m => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m]));
}

// ---------- 反代博客内容（blog.tmoc.qzz.io 的其余路径 → GitHub Pages，边缘缓存加速） ----------
// 仅 /api、/reader、/health 由 worker 处理；其余（正文 / 静态资源 / cipher 密文）反代到 GitHub Pages。
// 两个缓存层：CF 边缘缓存（cf.cacheTtl）+ Worker Cache API（同数据中心二次加速）。
async function proxyToContent(request, event) {
  const c = cfg();
  const url = new URL(request.url);
  const target = c.contentOrigin + url.pathname + url.search;
  if (request.method === 'GET' || request.method === 'HEAD') {
    try {
      const cached = await caches.default.match(request);
      if (cached) return cached;
    } catch (e) {}
    const resp = await fetch(target, {
      method: request.method,
      redirect: 'follow',
      cf: { cacheTtl: 300, cacheEverything: true },
    });
    if (resp.status === 200) {
      try { event.waitUntil(caches.default.put(request, resp.clone())); } catch (e) {}
    }
    return resp;
  }
  return await fetch(target, { method: request.method, body: request.body, redirect: 'follow' });
}

// ---------- entry ----------
async function handle(request, event) {
  const url = new URL(request.url);
  const p = url.pathname;
  const c = cfg();
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors(c) });
  try {
    // worker 专属命名空间：/api/* 全部由 worker 处理（OAuth / 解锁 / 管理），未知子路径返回 404
    if (p.startsWith('/api/')) {
      if (p === '/api/auth/authorize') return await authAuthorize(request, url);
      if (p === '/api/auth/callback' || p === '/api/auth/callback/') return await authCallback(request, url);
      if (p === '/api/unlock') return await unlock(request, url);
      if (p.startsWith('/api/admin/')) return await adminApi(request, url);
      return json({ ok: false, error: 'not_found' }, 404, c);
    }
    if (p === '/reader' || p.startsWith('/reader/')) return serveReader(url);
    if (p === '/health') return json({ ok: true, dev: c.dev }, 200, c);
    // 其余路径（博客内容）反代到 GitHub Pages 并边缘缓存 —— 实现「橙云加速」且 /api 保留给 worker
    return await proxyToContent(request, event);
  } catch (e) {
    return json({ ok: false, error: String(e), name: e && e.name }, 500, c);
  }
}

addEventListener('fetch', event => {
  event.respondWith(handle(event.request, event));
});
