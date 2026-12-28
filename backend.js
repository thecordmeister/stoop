// Connects Stoop to Supabase: sign-in, live data and photos. The database rules live in setup.sql.
window.Stoop = (() => {
  const C = window.STOOP;
  if (!C?.url || !C.key || !window.supabase) return null;
  const sb = supabase.createClient(C.url, C.key, { auth: { storageKey: 'stoop.auth' } });
  const mail = u => u.trim().toLowerCase() + '@' + C.domain;
  const fail = e => {
    const m = String(e?.message || e), x = new Error(m);
    x.code = /stoop:slow/.test(m) ? 'resource_exhausted' : /stoop:denied/.test(m) ? 'invalid_argument' : 'network';
    return x;
  };
  const ok = r => { if (r.error) throw fail(r.error); return r.data; };
  const newId = () => crypto.randomUUID();

  // Live data. Each listener holds the rows it matches; changes arrive over one channel.
  const subs = new Set(), gone = new Set();
  let ready;
  const snap = rows => ({ docs: rows.map(r => ({ id: r.path.split('/').pop(), data: () => r.data })), empty: !rows.length, metadata: { fromCache: false } });
  const hit = (q, r) => r.coll === q.coll && q.where.every(([k, v]) => r.data[k] === v);
  const sorted = (q, m) => { let a = [...m.values()]; if (q.desc) a.sort((x, y) => y.data.at - x.data.at); return q.lim ? a.slice(0, q.lim) : a; };
  const fetchRows = async q => {
    let r = sb.from('docs').select('path,coll,data,rev').eq('coll', q.coll);
    for (const [k, v] of q.where) r = r.eq('data->>' + k, String(v));
    if (q.desc) r = r.order('at', { ascending: false });
    return ok(await r.limit(q.lim || 1000));
  };
  const put = r => {
    if (gone.has(r.path)) return;
    for (const s of subs) if (hit(s.q, r)) { const o = s.rows.get(r.path); if (o && o.rev >= r.rev) continue; s.rows.set(r.path, r); s.emit(); }
  };
  const drop = p => {
    gone.add(p);
    for (const s of subs) { let c = false; for (const k of s.rows.keys()) if (k === p || k.startsWith(p + '/')) { s.rows.delete(k); c = true; } if (c) s.emit(); }
  };
  const load = async s => {
    try {
      const rows = await fetchRows(s.q); if (!subs.has(s)) return;
      const old = s.rows; s.rows = new Map();
      for (const r of rows) if (!gone.has(r.path)) { const o = old.get(r.path); s.rows.set(r.path, o && o.rev > r.rev ? o : r); }
      s.loaded = true; s.fire();
    } catch (e) { if (!s.loaded && subs.has(s)) s.retry = setTimeout(() => load(s), 3000); }
  };
  const reload = () => { for (const s of subs) load(s); };
  const connect = () => ready ||= new Promise(res => {
    // Data still loads if the live channel is slow to open.
    setTimeout(res, 4000);
    sb.channel('docs').on('postgres_changes', { event: '*', schema: 'public', table: 'docs' }, e =>
      e.eventType === 'DELETE' ? drop(e.old.path) : e.new?.data ? put(e.new) : reload()
    ).subscribe(st => { if (st === 'SUBSCRIBED') { res(); reload(); } });
  });
  let hiddenAt = 0;
  document.addEventListener('visibilitychange', () => { if (document.hidden) hiddenAt = Date.now(); else if (Date.now() - hiddenAt > 5000) reload(); });
  addEventListener('online', reload);

  const query = q => ({
    orderBy: () => query({ ...q, desc: true }), limit: lim => query({ ...q, lim }), where: (k, _, v) => query({ ...q, where: [...q.where, [k, v]] }),
    get: async () => snap(await fetchRows(q)),
    onSnapshot(cb) {
      const s = { q, rows: new Map(), loaded: false };
      s.fire = () => { s.t = 0; if (subs.has(s)) cb(snap(sorted(q, s.rows))); };
      s.emit = () => { if (s.loaded && !s.t) s.t = setTimeout(s.fire, 0); };
      subs.add(s); connect().then(() => { if (subs.has(s) && !s.loaded) load(s); });
      return () => { subs.delete(s); clearTimeout(s.retry); };
    }
  });
  const write = async (path, data, upd) => put(ok(await sb.rpc('doc_write', { p_path: path, p_data: data, p_update: upd })));
  const doc = path => ({ id: path.split('/').pop(), set: d => write(path, d, false), update: d => write(path, d, true), delete: async () => { ok(await sb.rpc('doc_delete', { p_path: path })); drop(path); } });
  const db = { doc, collection: p => ({ ...query({ coll: p, where: [] }), doc: () => doc(p + '/' + newId()), add: d => doc(p + '/' + newId()).set(d) }) };

  // Large photos are shrunk before upload, which also strips the location phones save in them.
  const shrink = async f => {
    if (f.type === 'image/gif') return f;
    const b = await createImageBitmap(f), k = Math.min(1, 1800 / Math.max(b.width, b.height)), c = document.createElement('canvas');
    c.width = Math.max(1, Math.round(b.width * k)); c.height = Math.max(1, Math.round(b.height * k)); c.getContext('2d').drawImage(b, 0, 0, c.width, c.height);
    const type = f.type === 'image/jpeg' ? 'image/jpeg' : 'image/webp';
    return new Promise((res, rej) => c.toBlob(o => o ? res(o) : rej(new Error('photo')), type, .85));
  };
  const assets = {
    url: id => C.url + '/storage/v1/object/public/photos/' + id,
    async upload(f) { const b = await shrink(f), id = newId(); ok(await sb.storage.from('photos').upload(id, b, { contentType: b.type, cacheControl: '31536000' })); return { id }; },
    async delete(id) { await sb.storage.from('photos').remove([id]); }
  };
  const profiles = async ids => { const o = {}; for (const p of ok(await sb.from('profiles').select('id,username,is_owner').in('id', ids))) o[p.id] = { name: p.username, owner: p.is_owner }; return o; };

  const authErr = e => {
    const m = String(e?.message || ''), c = e?.code;
    if (c === 'invalid_credentials') return 'That username and password don’t match.';
    if (c === 'user_already_exists') return 'That username is taken.';
    if (c === 'weak_password') return 'Pick a longer or less common password.';
    if (c === 'same_password') return 'That’s already your password.';
    if (/rate_limit/.test(c) || e?.status === 429) return 'Too many tries. Wait a few minutes, then try again.';
    if (c === 'email_not_confirmed') return 'Sign-ups aren’t finished being set up. The owner needs to turn off “Confirm email” in Supabase.';
    return /fetch|network/i.test(m) ? 'Can’t reach Stoop. Check your connection and try again.' : 'That didn’t work. Try again in a moment.';
  };
  return {
    db, assets, profiles,
    session: async () => (await sb.auth.getSession()).data.session?.user.id || null,
    onSignedOut: f => sb.auth.onAuthStateChange(e => { if (e === 'SIGNED_OUT') f(); }),
    async signIn(u, p) { const { error } = await sb.auth.signInWithPassword({ email: mail(u), password: p }); return error ? authErr(error) : ''; },
    async signUp(u, p, code) {
      const c = await sb.rpc('check_signup', { p_username: u, p_code: code });
      if (c.error) return authErr(c.error);
      if (c.data === 'code') return 'That invite code isn’t right. Ask whoever invited you for the current one.';
      if (c.data === 'taken') return 'That username is taken.';
      const { data, error } = await sb.auth.signUp({ email: mail(u), password: p, options: { data: { invite: code } } });
      return error ? authErr(error) : data.session ? '' : authErr({ code: 'email_not_confirmed' });
    },
    signOut: () => sb.auth.signOut({ scope: 'local' }),
    async setPassword(p) { const { error } = await sb.auth.updateUser({ password: p }); return error ? authErr(error) : ''; },
    resetPassword: async (u, p) => { ok(await sb.rpc('reset_password', { p_user: u, p_password: p })); },
    invite: async fresh => ok(await sb.rpc('invite_code', { p_new: !!fresh }))
  };
})();
