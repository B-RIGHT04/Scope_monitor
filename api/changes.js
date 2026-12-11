// Bug bounty scope monitor v3: per-hunter watchlists.
// Compares public scope data (arkadiyt/bounty-targets-data) between a checkpoint commit and the latest one.
// Stateless: the caller stores the checkpoint SHA. Watchlist comes from a Google Sheet CSV (WATCHLIST_URL).
const REPO = 'arkadiyt/bounty-targets-data';
const MAX_CHARS = 15000;

const slugOf = u => String(u || '').split('?')[0].replace(/\/+$/, '').split('/').pop();
const PLATFORMS = {
  hackerone: { label: 'HackerOne', key: p => p.handle, name: p => p.name, url: p => p.url,
    handles: p => [p.handle], ident: t => t.asset_identifier, type: t => t.asset_type, bounty: p => p.offers_bounties },
  bugcrowd: { label: 'Bugcrowd', key: p => p.url, name: p => p.name, url: p => p.url,
    handles: p => [slugOf(p.url)], ident: t => t.target || t.uri || t.name, type: t => t.type, bounty: p => (p.max_payout ? true : undefined) },
  intigriti: { label: 'Intigriti', key: p => p.id || p.handle, name: p => p.name, url: p => p.url,
    handles: p => [p.handle, p.company_handle], ident: t => t.endpoint, type: t => t.type, bounty: p => (p.max_bounty && p.max_bounty.value > 0) },
  yeswehack: { label: 'YesWeHack', key: p => String(p.id), name: p => p.name, url: () => 'https://yeswehack.com/programs',
    handles: () => [], ident: t => t.target, type: t => t.type, bounty: p => (p.max_bounty > 0) },
};
const norm = s => String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, '');

async function getText(url, tries = 3) {
  let err;
  for (let i = 0; i < tries; i++) {
    try {
      const r = await fetch(url, { headers: { 'User-Agent': 'scope-monitor/3.0' }, redirect: 'follow' });
      if (r.status === 404) return { status: 404 };
      if (!r.ok) throw new Error(`HTTP ${r.status} for ${url.split('?')[0]}`);
      return { status: 200, text: await r.text() };
    } catch (e) { err = e; await new Promise(s => setTimeout(s, 700 * (i + 1))); }
  }
  throw err;
}

async function headSha() {
  try {
    const r = await getText(`https://github.com/${REPO}.git/info/refs?service=git-upload-pack`);
    const m = r.text && r.text.match(/([0-9a-f]{40}) refs\/heads\/main\n/);
    if (m) return m[1];
  } catch (e) { /* fall through */ }
  const r = await fetch(`https://api.github.com/repos/${REPO}/commits/main`,
    { headers: { 'User-Agent': 'scope-monitor/3.0', Accept: 'application/vnd.github.sha' } });
  if (!r.ok) throw new Error('could not find latest commit');
  return (await r.text()).trim();
}

async function load(sha) {
  const out = {};
  await Promise.all(Object.keys(PLATFORMS).map(async pf => {
    const r = await getText(`https://raw.githubusercontent.com/${REPO}/${sha}/data/${pf}_data.json`);
    if (r.status === 404) { out[pf] = null; return; }
    const list = JSON.parse(r.text);
    const progs = new Map(), cfg = PLATFORMS[pf];
    for (const p of list) {
      const k = cfg.key(p);
      if (k == null) continue;
      const assets = new Map();
      for (const t of (p.targets && p.targets.in_scope) || []) {
        const id = cfg.ident(t);
        if (!id) continue;
        const ty = cfg.type(t) || 'unknown';
        assets.set(`${ty}|${id}`, { ty, id });
      }
      const ids = [cfg.name(p), ...cfg.handles(p)].map(norm).filter(Boolean);
      progs.set(String(k), { name: cfg.name(p), url: cfg.url(p), bounty: cfg.bounty(p), assets, ids });
    }
    out[pf] = progs;
  }));
  return out;
}

// ---------- watchlist ----------
function parseCsv(text) {
  const rows = []; let row = [], cell = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else q = false; } else cell += c; }
    else if (c === '"') q = true;
    else if (c === ',') { row.push(cell); cell = ''; }
    else if (c === '\n' || c === '\r') { if (c === '\r' && text[i + 1] === '\n') i++; row.push(cell); rows.push(row); row = []; cell = ''; }
    else cell += c;
  }
  if (cell !== '' || row.length) { row.push(cell); rows.push(row); }
  return rows.filter(r => r.some(x => x.trim() !== ''));
}
function platformsFrom(s) {
  const v = norm(s);
  if (!v || v === 'any' || v === 'all') return Object.keys(PLATFORMS);
  if (v.includes('hackerone') || v === 'h1') return ['hackerone'];
  if (v.includes('bugcrowd') || v === 'bc') return ['bugcrowd'];
  if (v.includes('intigriti') || v === 'inti') return ['intigriti'];
  if (v.includes('yeswehack') || v === 'ywh') return ['yeswehack'];
  return null;
}
function parseWatchlist(csv) {
  const rows = parseCsv(csv);
  if (!rows.length) return { hunters: new Map(), issues: ['watchlist is empty'] };
  const head = rows[0].map(h => h.toLowerCase());
  const col = re => head.findIndex(h => re.test(h));
  const cH = col(/hunter|name|who/), cS = col(/slack/), cP = col(/platform/), cG = col(/program/), cA = col(/active|on/);
  if (cS < 0 || cG < 0) return { hunters: new Map(), issues: ['watchlist needs "Slack ID" and "Program" columns'] };
  const hunters = new Map(), issues = [];
  for (const r of rows.slice(1)) {
    const act = cA >= 0 ? norm(r[cA]) : 'y';
    if (['n', 'no', 'off', 'false', '0', 'paused'].includes(act)) continue;
    const slack = (r[cS] || '').trim(), prog = (r[cG] || '').trim();
    if (!prog) continue;
    if (!/^[UW][A-Z0-9]{6,}$/.test(slack)) { issues.push(`row for "${prog}" has no valid Slack ID`); continue; }
    const pfs = platformsFrom(cP >= 0 ? r[cP] : '');
    if (!pfs) { issues.push(`unknown platform "${r[cP]}" for "${prog}"`); continue; }
    if (!hunters.has(slack)) hunters.set(slack, { name: (cH >= 0 && r[cH]) || slack, rows: [] });
    hunters.get(slack).rows.push({ pfs, q: prog });
  }
  return { hunters, issues };
}
function resolveRow(data, row) {
  const wholePlatform = ['*', 'all', 'everything'].includes(row.q.toLowerCase());
  const nq = norm(row.q);
  const hits = []; // {pf,key,name}
  const exact = [], partial = [];
  for (const pf of row.pfs) {
    const m = data[pf]; if (!m) continue;
    for (const [key, p] of m) {
      if (wholePlatform) { exact.push({ pf, key, name: p.name }); continue; }
      if (p.ids.includes(nq)) exact.push({ pf, key, name: p.name });
      else if (nq.length >= 3 && p.ids.some(i => i.includes(nq))) partial.push({ pf, key, name: p.name });
    }
  }
  if (exact.length) return { hits: exact, status: 'ok' };
  if (partial.length > 6) return { hits: [], status: 'ambiguous', names: partial.slice(0, 5).map(x => x.name) };
  if (partial.length) return { hits: partial, status: 'ok' };
  return { hits: [], status: 'none' };
}
function resolveHunter(h, oldD, newD) {
  const keys = new Set(), issues = [], resolved = [];
  for (const row of h.rows) {
    const rn = resolveRow(newD, row), ro = oldD ? resolveRow(oldD, row) : { hits: [] };
    for (const x of [...rn.hits, ...ro.hits]) keys.add(`${x.pf}:${x.key}`);
    for (const x of rn.hits) resolved.push(x);
    if (!rn.hits.length) {
      const where = row.pfs.length === 4 ? 'any platform' : PLATFORMS[row.pfs[0]].label;
      issues.push(rn.status === 'ambiguous'
        ? `"${row.q}" on ${where} is too broad (matches ${rn.names.join(', ')} and more). Use a more specific name.`
        : `"${row.q}" on ${where}: no program found. It may not be listed yet, or the name differs.`);
    }
  }
  return { keys, issues, resolved };
}

// ---------- diff ----------
function diff(oldD, newD) {
  const res = { newProgs: [], removedProgs: [], added: [], removed: [], anomalies: [] };
  for (const pf of Object.keys(PLATFORMS)) {
    const o = oldD[pf], n = newD[pf], label = PLATFORMS[pf].label;
    if (!o || !n) { res.anomalies.push(`${label}: data file missing at one of the two commits, skipped`); continue; }
    if (n.size < 5 || Math.abs(n.size - o.size) > Math.max(10, o.size * 0.5)) {
      res.anomalies.push(`${label}: program count went from ${o.size} to ${n.size}, looks like a data glitch, skipped`); continue;
    }
    for (const [k, p] of n) {
      const q = o.get(k), id = `${pf}:${k}`;
      if (!q) { res.newProgs.push({ id, label, ...p }); continue; }
      const add = [...p.assets.entries()].filter(([a]) => !q.assets.has(a)).map(([, v]) => v);
      const rem = [...q.assets.entries()].filter(([a]) => !p.assets.has(a)).map(([, v]) => v);
      if (add.length) res.added.push({ id, label, name: p.name, url: p.url, items: add });
      if (rem.length) res.removed.push({ id, label, name: p.name, url: p.url, items: rem });
    }
    for (const [k, q] of o) if (!n.has(k)) res.removedProgs.push({ id: `${pf}:${k}`, label, ...q });
  }
  return res;
}
function only(d, keys) {
  const f = x => keys.has(x.id);
  return { newProgs: d.newProgs.filter(f), removedProgs: d.removedProgs.filter(f), added: d.added.filter(f), removed: d.removed.filter(f), anomalies: [] };
}

function render(d, fromSha, toSha, title, footerNotes) {
  const nAdd = d.added.reduce((s, x) => s + x.items.length, 0);
  const nRem = d.removed.reduce((s, x) => s + x.items.length, 0);
  const lines = [`${title} (${fromSha.slice(0, 7)} to ${toSha.slice(0, 7)})`,
    `${d.newProgs.length} programs newly listed, ${d.removedProgs.length} no longer listed, ${nAdd} assets added to scope, ${nRem} assets removed from scope`];
  const bounty = p => (p.bounty === true ? 'bounty' : p.bounty === false ? 'no bounty' : 'bounty unknown');
  if (d.newProgs.length) {
    lines.push('', 'NEWLY LISTED');
    for (const p of d.newProgs) {
      const counts = {};
      for (const a of p.assets.values()) counts[a.ty] = (counts[a.ty] || 0) + 1;
      const cs = Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 4).map(([k, v]) => `${v} ${k}`).join(', ');
      lines.push(`[${p.label}] ${p.name} (${bounty(p)}; ${p.assets.size} in-scope: ${cs || 'none listed'})`, `  ${p.url}`);
      for (const a of [...p.assets.values()].slice(0, 8)) lines.push(`  + ${a.ty}: ${a.id}`);
      if (p.assets.size > 8) lines.push(`  ... and ${p.assets.size - 8} more`);
    }
  }
  const block = (t, arr, sign) => {
    if (!arr.length) return;
    lines.push('', t);
    for (const g of [...arr].sort((a, b) => b.items.length - a.items.length)) {
      lines.push(`[${g.label}] ${g.name}  ${g.url}`);
      for (const a of g.items.slice(0, 15)) lines.push(`  ${sign} ${a.ty}: ${a.id}`);
      if (g.items.length > 15) lines.push(`  ${sign} ... and ${g.items.length - 15} more`);
    }
  };
  block('SCOPE ADDED', d.added, '+');
  if (d.removedProgs.length) {
    lines.push('', 'NO LONGER LISTED (closed, paused or made private; check before testing)');
    for (const p of d.removedProgs) lines.push(`[${p.label}] ${p.name}  ${p.url}`);
  }
  block('SCOPE REMOVED (stop testing these until checked)', d.removed, '-');
  if (footerNotes && footerNotes.length) lines.push('', 'WATCHLIST NOTES', ...footerNotes);
  lines.push('', 'Source: community data (arkadiyt/bounty-targets-data), can lag the platforms. Confirm scope and rules on the program page before testing.');
  let text = lines.join('\n');
  if (text.length > MAX_CHARS) text = text.slice(0, MAX_CHARS - 120).replace(/\n[^\n]*$/, '') + '\n... message shortened';
  return { text, n: d.newProgs.length + d.removedProgs.length + nAdd + nRem };
}

function summary(h, rh, title) {
  const lines = [title];
  const byName = new Map();
  for (const x of rh.resolved) byName.set(`${x.pf}:${x.key}`, x);
  if (byName.size) {
    lines.push('Watching:');
    for (const x of [...byName.values()].slice(0, 40)) lines.push(`  [${PLATFORMS[x.pf].label}] ${x.name}`);
    if (byName.size > 40) lines.push(`  ... and ${byName.size - 40} more`);
  }
  if (rh.issues.length) lines.push('', 'Needs attention:', ...rh.issues.map(i => `  ${i}`));
  return lines.join('\n');
}

async function fetchWatchlist(csvOverride) {
  if (csvOverride != null) return parseWatchlist(csvOverride);
  const url = process.env.WATCHLIST_URL;
  if (!url) return null;
  const r = await getText(url);
  if (r.status !== 200 || /<html/i.test(r.text.slice(0, 300))) throw new Error('watchlist sheet is not readable: share it as "Anyone with the link can view"');
  return parseWatchlist(r.text);
}

async function run(since, opts = {}) {
  const head = await headSha();
  const wl = await fetchWatchlist(opts.csv);
  const mode = opts.mode || '';
  if (mode === 'check' || !since) {
    const d = await load(head);
    let progs = 0, assets = 0;
    for (const m of Object.values(d)) if (m) for (const p of m.values()) { progs++; assets += p.assets.size; }
    const messages = [];
    if (wl) for (const [slack, h] of wl.hunters) {
      const rh = resolveHunter(h, null, d);
      messages.push({ slackId: slack, hunter: h.name, text: summary(h, rh, mode === 'check' ? `Watchlist check for ${h.name}` : `Scope monitor started for ${h.name}. Changes to your watched programs will be posted here.`) });
    }
    const text = wl ? '' : `Scope monitor started. Now tracking ${progs} programs and ${assets} in-scope assets across HackerOne, Bugcrowd, Intigriti and YesWeHack. Changes will be posted from now on.`;
    return { status: mode === 'check' ? 'check' : 'baseline', sha: head, changed: true, text, messages, watchIssues: wl ? wl.issues : [], counts: { programs: progs, assets, hunters: wl ? wl.hunters.size : 0 } };
  }
  if (since === head) return { status: 'unchanged', sha: head, changed: false, text: '', messages: [] };
  const [oldD, newD] = await Promise.all([load(since), load(head)]);
  if (Object.values(oldD).every(v => v === null)) return { status: 'reset', sha: head, changed: true, messages: [],
    text: 'Scope monitor: the saved checkpoint was not found in the data history, so tracking was reset to now. Changes before this point were not compared.' };
  const d = diff(oldD, newD);
  if (!wl) {
    const r = render(d, since, head, 'Bug bounty scope changes', d.anomalies.length ? ['DATA NOTES', ...d.anomalies] : []);
    return { status: 'ok', sha: head, changed: r.n > 0, counts: { total: r.n }, text: r.n > 0 ? r.text : '', messages: [] };
  }
  const messages = [];
  for (const [slack, h] of wl.hunters) {
    const rh = resolveHunter(h, oldD, newD);
    const r = render(only(d, rh.keys), since, head, `Scope changes for your watchlist, ${h.name}`, rh.issues);
    if (r.n > 0) messages.push({ slackId: slack, hunter: h.name, text: r.text });
  }
  return { status: 'ok', sha: head, changed: messages.length > 0, text: '', messages, watchIssues: wl.issues, anomalies: d.anomalies, counts: { hunters: wl.hunters.size, messages: messages.length } };
}

module.exports = async (req, res) => {
  const want = process.env.SCOPE_TOKEN;
  const got = req.headers['x-token'] || (req.query && req.query.token);
  if (!want || got !== want) { res.status(401).json({ error: 'unauthorised' }); return; }
  const since = ((req.query && req.query.since) || '').trim();
  if (since && !/^[0-9a-f]{40}$/.test(since)) { res.status(400).json({ error: 'bad since' }); return; }
  try { res.status(200).json(await run(since, { mode: (req.query && req.query.mode) || '' })); }
  catch (e) { res.status(502).json({ error: String(e.message || e) }); }
};
module.exports._internals = { run, load, parseWatchlist, resolveRow };
