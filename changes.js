// Bug bounty scope monitor: compares public scope data (arkadiyt/bounty-targets-data)
// between a checkpoint commit and the latest commit. Stateless: caller stores the SHA.
const REPO = 'arkadiyt/bounty-targets-data';
const MAX_CHARS = 15000;

const PLATFORMS = {
  hackerone: { label: 'HackerOne', key: p => p.handle, name: p => p.name, url: p => p.url,
    ident: t => t.asset_identifier, type: t => t.asset_type, bounty: p => p.offers_bounties },
  bugcrowd: { label: 'Bugcrowd', key: p => p.url, name: p => p.name, url: p => p.url,
    ident: t => t.target || t.uri || t.name, type: t => t.type, bounty: p => (p.max_payout ? true : undefined) },
  intigriti: { label: 'Intigriti', key: p => p.id || p.handle, name: p => p.name, url: p => p.url,
    ident: t => t.endpoint, type: t => t.type, bounty: p => (p.max_bounty && p.max_bounty.value > 0) },
  yeswehack: { label: 'YesWeHack', key: p => String(p.id), name: p => p.name,
    url: p => 'https://yeswehack.com/programs', ident: t => t.target, type: t => t.type,
    bounty: p => (p.max_bounty > 0) },
};

async function getText(url, tries = 3) {
  let err;
  for (let i = 0; i < tries; i++) {
    try {
      const r = await fetch(url, { headers: { 'User-Agent': 'scope-monitor/2.0' } });
      if (r.status === 404) return { status: 404 };
      if (!r.ok) throw new Error(`HTTP ${r.status} for ${url}`);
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
    { headers: { 'User-Agent': 'scope-monitor/2.0', Accept: 'application/vnd.github.sha' } });
  if (!r.ok) throw new Error('could not find latest commit');
  return (await r.text()).trim();
}

async function load(sha) {
  const out = {};
  await Promise.all(Object.keys(PLATFORMS).map(async pf => {
    const r = await getText(`https://raw.githubusercontent.com/${REPO}/${sha}/data/${pf}_data.json`);
    if (r.status === 404) { out[pf] = null; return; }
    const list = JSON.parse(r.text);
    const progs = new Map();
    const cfg = PLATFORMS[pf];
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
      progs.set(String(k), { name: cfg.name(p), url: cfg.url(p), bounty: cfg.bounty(p), assets });
    }
    out[pf] = progs;
  }));
  return out;
}

function diff(oldD, newD) {
  const res = { newProgs: [], removedProgs: [], added: [], removed: [], anomalies: [] };
  for (const pf of Object.keys(PLATFORMS)) {
    const o = oldD[pf], n = newD[pf], label = PLATFORMS[pf].label;
    if (!o || !n) { res.anomalies.push(`${label}: data file missing at one of the two commits, skipped`); continue; }
    if (n.size < 5 || Math.abs(n.size - o.size) > Math.max(10, o.size * 0.5)) {
      res.anomalies.push(`${label}: program count went from ${o.size} to ${n.size}, looks like a data glitch, skipped`);
      continue;
    }
    for (const [k, p] of n) {
      const q = o.get(k);
      if (!q) { res.newProgs.push({ label, ...p }); continue; }
      const add = [...p.assets.entries()].filter(([a]) => !q.assets.has(a)).map(([, v]) => v);
      const rem = [...q.assets.entries()].filter(([a]) => !p.assets.has(a)).map(([, v]) => v);
      if (add.length) res.added.push({ label, name: p.name, url: p.url, items: add });
      if (rem.length) res.removed.push({ label, name: p.name, url: p.url, items: rem });
    }
    for (const [k, q] of o) if (!n.has(k)) res.removedProgs.push({ label, ...q });
  }
  return res;
}

function render(d, fromSha, toSha) {
  const nAdd = d.added.reduce((s, x) => s + x.items.length, 0);
  const nRem = d.removed.reduce((s, x) => s + x.items.length, 0);
  const lines = [];
  lines.push(`Bug bounty scope changes (${fromSha.slice(0, 7)} to ${toSha.slice(0, 7)})`);
  lines.push(`${d.newProgs.length} new programs, ${d.removedProgs.length} programs gone, ${nAdd} assets added to scope, ${nRem} assets removed from scope`);
  const sortAdd = [...d.added].sort((a, b) => b.items.length - a.items.length);
  const sortRem = [...d.removed].sort((a, b) => b.items.length - a.items.length);
  const bounty = p => (p.bounty === true ? 'bounty' : p.bounty === false ? 'no bounty' : 'bounty unknown');
  if (d.newProgs.length) {
    lines.push('', 'NEW PROGRAMS');
    for (const p of d.newProgs) {
      const counts = {};
      for (const a of p.assets.values()) counts[a.ty] = (counts[a.ty] || 0) + 1;
      const cs = Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 4).map(([k, v]) => `${v} ${k}`).join(', ');
      lines.push(`[${p.label}] ${p.name} (${bounty(p)}; ${p.assets.size} in-scope: ${cs || 'none listed'})`, `  ${p.url}`);
      for (const a of [...p.assets.values()].slice(0, 5)) lines.push(`  + ${a.ty}: ${a.id}`);
      if (p.assets.size > 5) lines.push(`  ... and ${p.assets.size - 5} more`);
    }
  }
  const block = (title, arr, sign) => {
    if (!arr.length) return;
    lines.push('', title);
    for (const g of arr) {
      lines.push(`[${g.label}] ${g.name}  ${g.url}`);
      for (const a of g.items.slice(0, 12)) lines.push(`  ${sign} ${a.ty}: ${a.id}`);
      if (g.items.length > 12) lines.push(`  ${sign} ... and ${g.items.length - 12} more`);
    }
  };
  block('SCOPE ADDED', sortAdd, '+');
  if (d.removedProgs.length) {
    lines.push('', 'PROGRAMS NO LONGER LISTED (closed, paused or made private; check before testing)');
    for (const p of d.removedProgs) lines.push(`[${p.label}] ${p.name}  ${p.url}`);
  }
  block('SCOPE REMOVED (stop testing these until checked)', sortRem, '-');
  if (d.anomalies.length) lines.push('', 'DATA NOTES', ...d.anomalies);
  lines.push('', 'Source: community data (arkadiyt/bounty-targets-data), can lag the platforms. Confirm scope and rules on the program page before testing.');
  let text = lines.join('\n');
  if (text.length > MAX_CHARS) text = text.slice(0, MAX_CHARS - 120).replace(/\n[^\n]*$/, '') + '\n... message shortened, re-run later or check the platforms for the rest';
  return { text, counts: { newPrograms: d.newProgs.length, programsGone: d.removedProgs.length, assetsAdded: nAdd, assetsRemoved: nRem } };
}

async function run(since) {
  const head = await headSha();
  if (!since) {
    const d = await load(head);
    let progs = 0, assets = 0;
    for (const m of Object.values(d)) if (m) for (const p of m.values()) { progs++; assets += p.assets.size; }
    return { status: 'baseline', sha: head, changed: true, counts: { programs: progs, assets },
      text: `Scope monitor started. Now tracking ${progs} programs and ${assets} in-scope assets across HackerOne, Bugcrowd, Intigriti and YesWeHack. Changes will be posted from now on.` };
  }
  if (since === head) return { status: 'unchanged', sha: head, changed: false, text: '' };
  const [oldD, newD] = await Promise.all([load(since), load(head)]).catch(e => { throw e; });
  const missing = Object.values(oldD).every(v => v === null);
  if (missing) return { status: 'reset', sha: head, changed: true,
    text: 'Scope monitor: the saved checkpoint was not found in the data history, so tracking was reset to now. Changes before this point were not compared.' };
  const d = diff(oldD, newD);
  const r = render(d, since, head);
  const any = r.counts.newPrograms + r.counts.programsGone + r.counts.assetsAdded + r.counts.assetsRemoved + d.anomalies.length;
  return { status: 'ok', sha: head, changed: any > 0, counts: r.counts, text: any > 0 ? r.text : '' };
}

module.exports = async (req, res) => {
  const want = process.env.SCOPE_TOKEN;
  const got = req.headers['x-token'] || (req.query && req.query.token);
  if (!want || got !== want) { res.status(401).json({ error: 'unauthorised' }); return; }
  const since = ((req.query && req.query.since) || '').trim();
  if (since && !/^[0-9a-f]{40}$/.test(since)) { res.status(400).json({ error: 'bad since' }); return; }
  try { res.status(200).json(await run(since)); }
  catch (e) { res.status(502).json({ error: String(e.message || e) }); }
};
module.exports._internals = { run, load, diff, render, headSha };
