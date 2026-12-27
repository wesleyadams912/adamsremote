// Accounts, computers and plans. Does nothing until the account service is configured.
if (HOSTED) (() => {
  const C = window.AR_CONFIG;
  // Signed in only until the page closes, unless the person ticks "Keep me signed in". Email links open in a new tab, so their one-time code is always kept.
  const KEEP = 'ar.keep', kept = () => store.get(KEEP, false) === true, safe = f => { try { return f(); } catch { return null; } };
  const box = { getItem: k => safe(() => sessionStorage.getItem(k)) ?? safe(() => localStorage.getItem(k)), removeItem: k => { safe(() => sessionStorage.removeItem(k)); safe(() => localStorage.removeItem(k)); },
    setItem: (k, v) => { box.removeItem(k); safe(() => (kept() || k.endsWith('-code-verifier') ? localStorage : sessionStorage).setItem(k, v)); } };
  const IDLE = 15 * 60000, BYE = 'Signed out after 15 minutes without use.'; let last = Number(safe(() => sessionStorage.getItem('ar.last'))) || Date.now();
  if (!kept() && Date.now() - last > IDLE) { safe(() => Object.keys(sessionStorage).filter(k => k.endsWith('-auth-token')).forEach(k => sessionStorage.removeItem(k))); auth.why = BYE; last = Date.now(); }
  const sb = supabase.createClient(C.url, C.key, { auth: { flowType: 'pkce', storage: box } });
  const PLANS = { free: ['Free', '1 computer'], pro: ['Pro', 'Up to 5 computers, $7.99 a month'], business: ['Business', 'Up to 25 computers, $19.99 a month'], owner: ['Owner', 'Everything, unlimited computers, free forever'] };
  const sha = async s => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))), x => x.toString(16).padStart(2, '0')).join('');
  let mode = 'in', user = null, timer = null;
  const el = (t, o = {}, ...k) => { const e = Object.assign(document.createElement(t), o); e.append(...k); return e; };
  const here = () => location.origin + location.pathname;
  const say = t => $('dnote').textContent = t;

  function auth(m, msg = '') {
    mode = m; $('auth').hidden = false; $('dash').hidden = true; $('out').hidden = true; clearInterval(timer);
    const T = { in: ['Sign in', 'Sign in'], up: ['Create your account', 'Create account'], reset: ['Reset your password', 'Save new password'], set: ['Choose a new password', 'Save password'] }[m];
    $('at').textContent = T[0]; $('ago').textContent = T[1]; $('ap').textContent = msg; $('ap').hidden = !msg; $('aerr').textContent = '';
    $('aew').hidden = m === 'set'; $('ae').required = m !== 'set'; $('arw').hidden = m !== 'reset'; $('arc').required = m === 'reset'; $('arc').value = ''; $('apl').textContent = m === 'reset' || m === 'set' ? 'New password' : 'Password'; $('apass').required = true; $('apass').autocomplete = m === 'in' ? 'current-password' : 'new-password';
    $('keepw').hidden = m !== 'in'; $('keep').checked = kept(); $('apass').minLength = m === 'in' ? 1 : 10; $('phint').hidden = m === 'in'; $('agree').hidden = m !== 'up'; $('aok').required = m === 'up'; $('aswap').textContent = m === 'in' ? 'Create an account' : 'I already have an account'; $('aswap').hidden = m === 'set'; $('aforgot').hidden = m !== 'in';
  }
  $('aswap').onclick = () => auth(mode === 'in' ? 'up' : 'in'); $('aforgot').onclick = () => auth('reset');
  const plain = e => ({ invalid_credentials: "That email and password don't match.", email_not_confirmed: 'Open the link in the email we sent you first, then sign in.', user_already_exists: 'You already have an account. Sign in instead.', weak_password: 'Choose a stronger password.', over_email_send_rate_limit: 'Too many emails sent. Wait a few minutes and try again.', same_password: 'That is already your password.', email_address_not_authorized: "New accounts aren't open to everyone yet. Please check back soon.", signup_disabled: "New accounts aren't open yet. Please check back soon.", over_request_rate_limit: 'Too many tries. Wait a few minutes and try again.' }[e.code] || e.message || 'Something went wrong. Try again.');
  $('auth').onsubmit = async e => {
    e.preventDefault(); $('aerr').textContent = ''; $('ago').disabled = true; const email = $('ae').value.trim(), password = $('apass').value;
    if (mode === 'in') store.set(KEEP, $('keep').checked); else if (mode === 'up') store.set(KEEP, false);
    try {
      const r = mode === 'in' ? await sb.auth.signInWithPassword({ email, password }) : mode === 'up' ? await sb.auth.signUp({ email, password, options: { emailRedirectTo: here() } }) : mode === 'reset' ? await sb.rpc('reset_password', { p_email: email, p_code: $('arc').value, p_password: password }) : await sb.auth.updateUser({ password });
      if (r.error) throw r.error; if (mode === 'reset' && !r.data) throw new Error("That email and recovery code don't match."); $('apass').value = '';
      if (mode === 'up' && !r.data.session) auth('in', 'Check your email and open the link to finish. Then sign in here.');
      else if (mode === 'reset') auth('in', 'Your password is changed. Sign in, then save your new recovery code.');
      else if (mode === 'set') { note('Password saved'); load(); }
    } catch (x) { $('aerr').textContent = plain(x); }
    $('ago').disabled = false;
  };
  const ago = t => { const m = Math.max(1, Math.round((Date.now() - new Date(t)) / 60000)); return m < 60 ? m + ' min ago' : m < 1440 ? Math.round(m / 60) + ' hr ago' : Math.round(m / 1440) + ' days ago'; };

  async function load() {
    const { data, error } = await sb.rpc('my_account');
    if (error) { if (user) say("Couldn't load your account. Check your internet."); return; }
    $('auth').hidden = true; $('dash').hidden = false; $('out').hidden = false; $('who').textContent = user?.email || '';
    $('dlist').replaceChildren(...data.devices.map(d => {
      const go = el('button', { className: 'go', disabled: !d.active }, el('b', { textContent: d.name }), el('span', { className: d.active && d.online ? 'on' : '', textContent: !d.active ? 'Paused. Upgrade to use it again' : d.online ? 'Online' : 'Offline, last seen ' + ago(d.last_seen) }));
      if (d.active) go.append(el('em', { textContent: 'Connect' }));
      go.onclick = () => connect({ key: d.key, name: d.name });
      const rm = el('button', { className: 'bad', textContent: 'Remove' }); rm.setAttribute('aria-label', 'Remove ' + d.name);
      rm.onclick = async () => { if (!confirm('Remove ' + d.name + '? Nobody can connect to it until you add it again.')) return; await sb.from('devices').delete().eq('id', d.id); load(); };
      return el('li', {}, go, rm);
    }));
    if (!data.devices.length) { $('dlist').append(el('li', { textContent: 'None yet. Add your first one below.' })); $('addbox').open = true; } $('dhow').hidden = !data.devices.length;
    if (!recCode) recShow(!data.recovery);
    const [n, t] = PLANS[data.plan]; $('pn').textContent = n; $('pd').textContent = t + (data.cancels && data.period_end ? '. Ends ' + new Date(data.period_end).toLocaleDateString() : data.status === 'past_due' ? '. Your last payment failed. Update your card to keep it.' : '');
    const b = (label, a, main) => el('button', { textContent: label, className: main ? 'main' : '', onclick: ev => pay(ev.target, a) });
    $('pb').replaceChildren(...(data.plan === 'owner' ? [] : !C.billing ? [el('p', { textContent: 'Bigger plans are coming soon.' })] : data.plan === 'free' ? [b('Get Pro, $7.99 a month', { action: 'checkout', plan: 'pro' }, 1), b('Get Business, $19.99 a month', { action: 'checkout', plan: 'business' })] : [b('Change plan or cancel', { action: 'portal' })]));
    RELAY().catch(() => {}); return data;
  }
  // Recovery code: made here, shown once. The server keeps only a fingerprint of it.
  let recCode = ''; const recShow = (on, fresh) => { $('rec').hidden = !on; $('recc').hidden = !recCode; $('recc').textContent = recCode; $('recgo').hidden = !!recCode; $('reccopy').hidden = $('recfile').hidden = $('recok').hidden = !recCode; $('rect').textContent = recCode ? 'Keep it somewhere safe. It works once, and we can\'t show it again.' : fresh ? 'Your old code stops working when you make a new one.' : "It's the only way back in if you forget your password."; };
  $('recgo').onclick = async () => { const c = AR.format(AR.clean(AR.newKey()).slice(0, 20)); const { error } = await sb.rpc('set_recovery', { p_code: c }); if (error) return say("Couldn't make a code. Try again."); recCode = c; recShow(true); };
  $('reccopy').onclick = async () => { try { await navigator.clipboard.writeText(recCode); note('Copied'); say('Copied. Paste it somewhere safe.'); } catch { say('Press and hold the code to copy it.'); } };
  $('recfile').onclick = () => { const a = el('a', { href: URL.createObjectURL(new Blob(['AdamsRemote recovery code\nAccount: ' + (user?.email || '') + '\nCode: ' + recCode + '\n\nUse it at adamsremote.app if you forget your password. It works once.\n'], { type: 'text/plain' })), download: 'AdamsRemote recovery code.txt' }); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000); };
  $('recok').onclick = () => { recCode = ''; recShow(false); say(''); }; $('newrec').onclick = () => { recCode = ''; recShow(true, true); $('rec').scrollIntoView({ block: 'center' }); };
  $('redf').onsubmit = async e => { e.preventDefault(); $('rerr').textContent = ''; const { data, error } = await sb.rpc('redeem_code', { p_code: $('rc').value }); if (error || !data) return $('rerr').textContent = "That code isn't right, or it was already used."; $('rc').value = ''; say('Code accepted. Your account is now Owner: free forever, unlimited computers.'); load(); scrollTo(0, 0); };
  $('hc').oninput = e => { $('herr').textContent = ''; if (e.target.selectionStart === e.target.value.length) e.target.value = AR.clean(e.target.value).slice(0, 12).replace(/(.{4})(?=.)/g, '$1-'); };
  $('helpf').onsubmit = e => { e.preventDefault(); const c = AR.clean($('hc').value); $('herr').textContent = c.length === 12 ? '' : 'The help code has 12 letters and numbers.'; if (c.length !== 12) return; $('hc').value = ''; connect({ key: c, name: 'their computer', help: true }); };
  async function fn(body) { const { data: { session } } = await sb.auth.getSession(); const r = await fetch(C.url + '/functions/v1/billing', { method: 'POST', headers: { apikey: C.key, authorization: 'Bearer ' + session?.access_token, 'content-type': 'application/json' }, body: JSON.stringify(body) }); const j = await r.json(); if (!r.ok) throw new Error(j.error); return j; }
  // A relay pass, ready before Connect is pressed. Without one, direct connections still work.
  let pass = null; window.RELAY = async () => { if (pass && Date.now() - pass.at < 3 * 3600000) return pass.ice; const { data: { session } } = await sb.auth.getSession(); if (!session) return []; const r = await fetch(C.url + '/functions/v1/relay', { method: 'POST', headers: { apikey: C.key, authorization: 'Bearer ' + session.access_token }, signal: AbortSignal.timeout(5000) }); if (!r.ok) return []; const ice = (await r.json()).iceServers || []; if (ice.length) pass = { ice, at: Date.now() }; return ice; };
  async function pay(btn, a) { btn.disabled = true; try { location.href = (await fn(a)).url; } catch (e) { say(e.message); btn.disabled = false; } }

  $('jc').oninput = e => { if (e.target.selectionStart === e.target.value.length) e.target.value = AR.clean(e.target.value).slice(0, 8).replace(/(.{4})(?=.)/, '$1-'); };
  $('joinf').onsubmit = async e => {
    e.preventDefault(); $('jerr').textContent = ''; const c = AR.clean($('jc').value); if (c.length !== 8) { $('jerr').textContent = 'The code has 8 letters and numbers.'; return; }
    const { data, error } = await sb.rpc('link_approve', { p_code_hash: await sha('link:' + c) });
    if (error || data.error) { $('jerr').textContent = error ? 'Something went wrong. Try again.' : { code: "That code isn't right, or it expired. Check the app for the current one.", tries: 'Too many tries. Wait an hour.', limit: 'Your plan is full. Upgrade below, or remove a computer first.' }[data.error]; return; }
    $('jc').value = ''; $('addbox').open = false; say(data.name + ' is in your account. It comes online in a few seconds.'); load();
  };
  $('out').onclick = async () => { await sb.auth.signOut({ scope: 'local' }); };
  $('chpw').onclick = () => auth('set');
  $('delacct').onclick = async () => { if (prompt('This ends your plan now and removes all your computers. It cannot be undone. Type DELETE to continue.') !== 'DELETE') return; try { if (C.billing) await fn({ action: 'delete-account' }); else { const { error } = await sb.rpc('delete_account'); if (error) throw new Error("Your account couldn't be deleted. Try again."); } await sb.auth.signOut({ scope: 'local' }); auth('up', 'Your account was deleted.'); } catch (e) { say(e.message); } };

  // Nobody stays signed in on a page left open, unless they chose to.
  const used = () => { last = Date.now(); safe(() => sessionStorage.setItem('ar.last', last)); }, idle = () => { if (ses) used(); else if (user && !kept() && Date.now() - last > IDLE) { auth.why = BYE; used(); sb.auth.signOut({ scope: 'local' }); } };
  for (const e of ['pointerdown', 'keydown']) addEventListener(e, () => { idle(); used(); }, true); setInterval(idle, 10000); document.addEventListener('visibilitychange', idle);

  let recovering = false;
  sb.auth.onAuthStateChange((ev, s) => setTimeout(async () => {
    const was = user?.id; user = s?.user || null;
    if (ev === 'PASSWORD_RECOVERY') { recovering = true; return auth('set'); }
    if (!user) { recCode = ''; if ($('sess').hidden === false) leave(); $('dlist').replaceChildren(); const why = auth.why || ''; auth.why = ''; return auth(!why && !was && new URLSearchParams(location.search).has('new') ? 'up' : 'in', why); }
    if (recovering || user.id === was) return; const d = await load(); clearInterval(timer); timer = setInterval(() => { if (!document.hidden && !$('home').hidden && !$('dash').hidden) load(); }, 20000);
    if (new URLSearchParams(location.search).has('paid')) { history.replaceState(null, '', location.pathname); say('Thank you. Your new plan switches on within a minute.'); for (let i = 0; i < 15; i++) { await new Promise(r => setTimeout(r, 4000)); const x = await load(); if (x && x.plan !== 'free') { say(PLANS[x.plan][0] + ' is on.'); break; } } }
  }, 0));
})();
