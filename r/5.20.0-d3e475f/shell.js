// The page around the programs: access code, list of the candidates, archive, and new revisions.
// The programs and pictures on the server are encrypted. The key is made from the access code here in the browser, and neither ever leaves it.
const $ = id => document.getElementById(id), text = new TextEncoder(), POLL = 30000, QUIET = 60000;
// Everything a revision needs is in one folder, r/<version>/, this file too. So an older page that a browser still remembers never meets files it does not know.
const version = /\/r\/([^/]+)\//.exec(import.meta.url)[1];
let key, info, open = '', frame, program, urls = [], earlier = {};

// ---- what can go wrong ---------------------------------------------------------------
/** A file from the server. Only when one does not arrive can the connection be to blame, or something on the way. */
const lost = address => Object.assign(new Error('Did not arrive: ' + address), { name: 'Lost', file: address.split('?')[0].split('/').pop() });
async function get(address, how) { let r; try { r = await fetch(address, how); } catch { /* r stays empty */ } if (!r?.ok) throw lost(address); return r; }
async function trouble(x, refused) {
  console.warn(x); if (x.name === 'OperationError') return refused;
  if (x.name !== 'Lost') return 'The demonstration does not work in this browser. Please update it, or use another one.';
  // The smallest file of the site tells a lost connection from a file that is held back on the way.
  return latest().then(() => `The file ${x.file} did not arrive, although the website answers. A firewall, a web filter or a download program may be holding it back.`, () => 'The demonstration could not be reached. Check the connection.');
}

// ---- protected files -----------------------------------------------------------------
const same = code => code.toUpperCase().replace(/O/g, '0').replace(/[IL]/g, '1').replace(/[^0-9A-Z]/g, '');
async function keyOf(code) {
  const raw = await crypto.subtle.importKey('raw', text.encode(same(code)), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: text.encode('alcms-demo'), iterations: 600000 }, raw, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
}
/** app: the latest programs. app-3: those of state 3 (site.json). info: descriptions, pictures of the candidates, and the revision. archive: one picture of each variant in the archive. versions-3: pictures of all archived versions of variant 10.
 *  All are JSON, compressed, encrypted, and written as text in a JSON file again: firewalls and download programs often hold back files of an unknown type. */
async function load(name, k = key) {
  const address = `r/${version}/${name}.json`, r = await get(address); let b; try { b = Uint8Array.from(atob(await r.json()), c => c.charCodeAt(0)); } catch { throw lost(address); } // a web filter may answer with a page of its own
  const packed = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.subarray(0, 12), additionalData: text.encode(`${version}/${name}`) }, k, b.subarray(12));
  if (!window.DecompressionStream) return JSON.parse(new TextDecoder().decode(unpack(new Uint8Array(packed))));
  return new Response(new Blob([packed]).stream().pipeThrough(new DecompressionStream('gzip'))).json();
}
/** The same for browsers from before 2023, which cannot unpack by themselves. Reads gzip as site.py writes it: ten bytes in front, and the size in the last four (RFC 1951 and 1952). */
function unpack(b) {
  const out = new Uint8Array(new DataView(b.buffer).getUint32(b.length - 4, true)); let at = 10, bits = 0, have = 0, to = 0;
  const take = n => { while (have < n) { bits |= b[at++] << have; have += 8; } const v = bits & ((1 << n) - 1); bits >>>= n; have -= n; return v; };
  const tree = lengths => { const count = new Uint16Array(16), next = new Uint16Array(16), symbols = []; lengths.forEach(l => { count[l]++; }); count[0] = 0; for (let i = 1; i < 16; i++) next[i] = next[i - 1] + count[i - 1]; lengths.forEach((l, i) => { if (l) symbols[next[l]++] = i; }); return { count, symbols }; };
  const read = t => { let code = 0, first = 0, index = 0; for (let l = 1; l < 16; l++) { code |= take(1); const c = t.count[l]; if (code - c < first) return t.symbols[index + code - first]; index += c; first = (first + c) << 1; code <<= 1; } throw new Error('damaged file'); };
  const LONG = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258], BACK = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
  for (let last = 0; !last;) {
    last = take(1); const kind = take(2); let letters, backs;
    if (kind === 0) { bits = have = 0; const n = b[at] | b[at + 1] << 8; out.set(b.subarray(at + 4, at + 4 + n), to); at += 4 + n; to += n; continue; }
    if (kind === 1) { letters = tree(Array.from({ length: 288 }, (_, i) => i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8)); backs = tree(Array(30).fill(5)); }
    else {
      const many = take(5) + 257, far = take(5) + 1, n = take(4) + 4, short = Array(19).fill(0), all = []; for (let i = 0; i < n; i++) short[[16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15][i]] = take(3);
      for (const t = tree(short); all.length < many + far;) { const v = read(t); if (v < 16) all.push(v); else { const l = v === 16 ? all[all.length - 1] : 0; for (let i = v === 16 ? 3 + take(2) : v === 17 ? 3 + take(3) : 11 + take(7); i; i--) all.push(l); } }
      letters = tree(all.slice(0, many)); backs = tree(all.slice(many));
    }
    for (let v; (v = read(letters)) !== 256;) {
      if (v < 256) { out[to++] = v; continue; }
      v -= 257; const n = LONG[v] + take(v < 8 || v === 28 ? 0 : (v >> 2) - 1), d = read(backs), from = to - BACK[d] - take(d < 4 ? 0 : (d >> 1) - 1); for (let i = 0; i < n; i++) out[to++] = out[from + i];
    }
  }
  return out;
}

// The key is remembered on this device in a form that cannot be read out, only used.
const store = (mode, act) => new Promise((yes, no) => { const q = indexedDB.open('alcms-demo', 1); q.onupgradeneeded = () => q.result.createObjectStore('k'); q.onerror = () => no(q.error); q.onsuccess = () => { const t = act(q.result.transaction('k', mode).objectStore('k')); t.onsuccess = () => yes(t.result); t.onerror = () => no(t.error); }; });
const remember = k => store('readwrite', s => s.put(k, 'key')).catch(() => {}), remembered = () => store('readonly', s => s.get('key')).catch(() => null);

// ---- views -----------------------------------------------------------------------------
// The programs have their own zoom. If the list was zoomed by the browser, that is undone when a program opens, because nobody could undo it there.
const page = document.querySelector('meta[name=viewport]'), usual = page.content;
const show = id => { page.content = usual + (id === 'stage' ? ', maximum-scale=1' : ''); for (const v of ['gate', 'list', 'archive', 'versions', 'stage']) $(v).hidden = v !== id; };
const make = (tag, content, ...kids) => { const e = document.createElement(tag); if (content) e.textContent = content; e.append(...kids); return e; };
const nameOf = n => 'Variant ' + n;
/** Versions of variant n that can be opened, the latest first, as they are called: '5.2', '5.1', '4'. */
const versions = n => info.variants[n - 1].versions;
/** Two tiers (G97): the latest version of a candidate is in the list, everything else is in the archive. '': this variant has nothing in the list. */
const current = n => info.candidates.includes(n) ? versions(n)[0] : '', archived = n => versions(n).filter(v => v !== current(n));
/** WebP from the latest programs, JPEG from the earlier ones. */
const picture = base64 => { const u = URL.createObjectURL(new Blob([Uint8Array.from(atob(base64), c => c.charCodeAt(0))], { type: base64.startsWith('/9j/') ? 'image/jpeg' : 'image/webp' })); urls.push(u); return u; };
function card(address, src, ...words) { const img = make('img'), a = make('a', '', img, ...words); img.alt = ''; if (src) img.src = src; a.href = address; return make('li', '', a); }
function list() {
  urls.forEach(URL.revokeObjectURL); urls = []; earlier = {}; $('stored').replaceChildren();
  $('revision').textContent = `Release ${info.version}, ${info.date}.`;
  // The leading candidate (G137) has one word beside its name and a stronger frame.
  $('cards').replaceChildren(...info.candidates.map(n => {
    const v = info.variants[n - 1], first = n === info.leading, name = make('span', nameOf(n)), e = card(`#${n}/${current(n)}`, v.picture && picture(v.picture), make('h2', '', name, make('span', 'Version ' + current(n))), make('p', v.text));
    if (first) { const word = make('strong', 'Leading'); name.append(' ', word); e.className = 'leading'; }
    return e;
  }));
}
/** One card for each variant that has something in the archive. The pictures are loaded when somebody opens it. */
function archive() {
  if ($('stored').firstChild) return;
  const all = info.variants.map((_, i) => i + 1).filter(n => archived(n).length);
  $('stored').replaceChildren(...all.map(n => { const v = archived(n), last = v[v.length - 1]; return card('#' + n, '', make('h2', nameOf(n)), make('p', `${current(n) ? 'Earlier versions' : 'All versions'}: ${last === v[0] ? last : `${last} to ${v[0]}`}`)); }));
  load('archive').then(pictures => $('stored').querySelectorAll('a').forEach(a => { const p = pictures[a.hash.slice(1)]; if (p) a.firstChild.src = picture(p); })).catch(e => console.warn(e));
}

// The archived versions of one variant, newest first. The pictures never get smaller than one can tell apart: when there are more than fit, the row scrolls, and on a narrow phone they stand below each other.
function choose(n, from) {
  const all = archived(n); $('versions').querySelector('h1').textContent = document.title = nameOf(n);
  $('strip').replaceChildren(...all.map(v => { const last = v === versions(n)[0], e = card(`#${n}/${v}`, earlier[n]?.[v], make('h2', 'Version ' + v, ...last ? [make('span', 'Latest')] : [])); if (last) e.className = 'latest'; return e; }));
  const at = [...$('strip').querySelectorAll('a')], a = at[Math.max(0, all.indexOf(from))]; a.focus({ preventScroll: true }); $('strip').scrollLeft = 0; a.scrollIntoView({ block: 'nearest', inline: 'nearest' }); scrolled();
  if (!earlier[n]) load('versions-' + n).then(pictures => { earlier[n] = Object.fromEntries(Object.entries(pictures).map(([v, p]) => [v, p && picture(p)])); at.forEach(a => { const p = earlier[n][a.hash.split('/')[1]]; if (p) a.firstChild.src = p; }); }).catch(e => console.warn(e)); // without pictures the versions can still be opened
}
function scrolled() { const s = $('strip'), most = s.scrollWidth - s.clientWidth; $('scroll').hidden = most < 2; $('newer').disabled = s.scrollLeft < 2; $('older').disabled = s.scrollLeft > most - 2; }
function scroll(way) { const s = $('strip'), step = s.firstChild.offsetWidth + parseFloat(getComputedStyle(s).columnGap); s.scrollBy({ left: way * step * Math.max(1, Math.floor(s.clientWidth / step)), behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' }); }
$('strip').addEventListener('scroll', scrolled); new ResizeObserver(scrolled).observe($('strip')); $('newer').addEventListener('click', () => scroll(-1)); $('older').addEventListener('click', () => scroll(1));
const UP = { archive: '', versions: 'archive' }, up = () => { for (const v in UP) if (!$(v).hidden) { location.hash = UP[v]; return; } };
$('home').addEventListener('click', up); $('back').addEventListener('click', up); document.addEventListener('keydown', e => { if (e.key === 'Escape') up(); });

function run(n, v) {
  if (frame) frame.remove(); program = null; open = `${n}/${v}`; const name = `${nameOf(n)}, version ${v}`; $('notice').hidden = true; document.title = 'Loading ' + name; $('wait').textContent = `Loading ${name}…`; show('stage');
  frame = document.createElement('iframe'); frame.title = name; frame.allow = 'autoplay; fullscreen'; frame.src = `r/${version}/run.html?p=${n}${v === info.version ? '' : '&v=' + (info.states.indexOf(v) + 1)}`; $('work').append(frame); scaled(1); lay(); if (!hand.matches && diagonal() === undefined) askSize();
}
function close() { if (grown && document.fullscreenElement) document.exitFullscreen().catch(() => {}); grown = false; if (frame) frame.remove(); frame = program = null; open = ''; $('size').hidden = true; document.title = 'ALCMS demonstration'; }
/** The address says what is shown: nothing for the list, #archive, #10 for the archived versions of variant 10, #10/2 for version 2 of it. */
function route() {
  if (!key) return; const [, which, v] = /^#(\d+)(?:\/([\d.]+))?$/.exec(location.hash) ?? [], n = Number(which), known = n >= 1 && n <= info.variants.length;
  if (known && versions(n).includes(v)) { if (open !== `${n}/${v}`) run(n, v); return; }
  const was = open; if (was) rest(); close();
  if (known && archived(n).length) { show('versions'); choose(n, was.split('/')[1]); }
  else if (location.hash === '#archive') { show('archive'); archive(); }
  else { show('list'); $('cards').querySelector(`a[href="#${was}"]`)?.focus({ preventScroll: true }); }
}
// The tap that leaves a program would otherwise go through to the page below and open the card that appears under the finger.
function rest() { for (const v of ['list', 'archive', 'versions']) { $(v).style.pointerEvents = 'none'; setTimeout(() => { $(v).style.pointerEvents = ''; }, 500); } }

// ---- phones and tablets: turning and zooming ---------------------------------------------
// The programs are wide. On a device held upright they open turned by a quarter. When the device turns the page, they follow by themselves.
// The key Turn is for everything else: rotation lock, or holding the device the other way round. The choice is kept for each way of holding it.
const hand = matchMedia('(pointer: coarse) and (max-width: 1400px) and (max-height: 1400px)'), upright = matchMedia('(orientation: portrait)');
const TURNS = { tall: [90, 270, 0], wide: [0, 180] }, turned = { tall: 90, wide: 0 }, held = () => upright.matches ? 'tall' : 'wide';
function lay() { const turn = hand.matches ? turned[held()] : 0; $('tools').hidden = !hand.matches; $('stage').dataset.turn = turn; $('stage').toggleAttribute('data-tall', hand.matches && upright.matches && turn === 0); real(); }
function scaled(z) { $('less').disabled = $('whole').disabled = z === 1; }
for (const m of [hand, upright]) m.addEventListener('change', lay);
$('turn').addEventListener('click', () => { const all = TURNS[held()]; turned[held()] = all[(all.indexOf(turned[held()]) + 1) % all.length]; lay(); });
$('more').addEventListener('click', () => program?.zoom(1.5)); $('less').addEventListener('click', () => program?.zoom(1 / 1.5)); $('whole').addEventListener('click', () => program?.zoom(0));
$('stage').addEventListener('gesturestart', e => e.preventDefault());

// ---- computers: the true size of a 15.6-inch screen -----------------------------------------
// The programs are made for a screen of 345.4 by 194.3 millimetres. On a computer they appear in exactly this size, whatever the screen. Where the window is smaller they fill it.
// A browser does not know how large a screen really is. So each screen is asked for once, and until then the usual assumption holds: 96 pixels to the inch.
const PROGRAM = [345.4, 194.3], INCH = 25.4, SIZES = [13.3, 14, 15.6, 16, 17.3, 19, 21.5, 22, 23, 24, 25, 27, 28, 32, 34, 43];
/** Firefox counts the screen in pixels of the zoomed page, the others in pixels at 100 %. */
const gecko = CSS.supports('-moz-orient', 'inline'), LEVELS = [.25, .33, .5, .67, .75, .8, .9, 1, 1.1, 1.25, 1.5, 1.75, 2, 2.5, 3, 4, 5], SCALES = [1, 1.25, 1.5, 1.75, 2, 2.25, 2.5, 2.75, 3, 3.5, 4];
/** The zoom of the browser. It is not told either: the ratio of window to page shows it roughly, and only some steps exist, which together with the scale of the screen must give devicePixelRatio. */
function browserZoom() {
  if (gecko) return 1; const rough = outerWidth / innerWidth, off = z => Math.abs(Math.log(z / rough)), nearest = all => all.reduce((a, b) => off(b) < off(a) ? b : a);
  const fits = typeof GestureEvent === 'undefined' ? LEVELS.filter(z => SCALES.some(s => Math.abs(z * s / devicePixelRatio - 1) < .012)) : []; return rough > 0 && Number.isFinite(rough) ? nearest(fits.length ? fits : LEVELS) : 1;
}
/** Where a screen is and how many pixels it has. In Firefox, whole numbers of a zoomed page are multiplied, so the same screen can differ by a few pixels. */
function screenKey() {
  const k = gecko ? devicePixelRatio : 1, now = [screen.width, screen.height, screen.availLeft || 0, screen.availTop || 0].map(v => Math.round(v * k));
  return gecko && Object.keys(known).find(q => q.split('x').every((v, i) => Math.abs(v - now[i]) <= 4)) || now.join('x');
}
let known = {}; try { known = JSON.parse(localStorage.getItem('alcms-screens')) || {}; } catch { /* asked again next time */ }
/** Inches from corner to corner. 0: the visitor does not know it. undefined: not asked yet. */
const diagonal = () => known[screenKey()];
/** Whether the bars of the browser leave too little room for the true size. Then keys would be smaller than intended, so opening a program also asks for the full screen (rule SCR-37). It is left again with the program. */
let grown = false;
function roomy() {
  const k = density(); if (hand.matches || !document.fullscreenEnabled || document.fullscreenElement || innerWidth >= PROGRAM[0] * k * .99 && innerHeight >= PROGRAM[1] * k * .99) return;
  grown = true; document.documentElement.requestFullscreen().catch(() => { grown = false; }); // only possible while somebody presses something
}
for (const id of ['cards', 'strip']) $(id).addEventListener('click', e => { if (e.target.closest('a') && !e.ctrlKey && !e.shiftKey && !e.metaKey) roomy(); });
/** Pixels of this page in one millimetre of the screen. */
function density() { const d = diagonal(), z = browserZoom(); return d ? Math.hypot(screen.width, screen.height) / (d * INCH * z) : 96 / INCH / z; }
function real() {
  if (!frame) return; const { style } = frame, work = $('work'), w = work.clientWidth, h = work.clientHeight;
  if (hand.matches) { for (const p of ['flex', 'width', 'height', 'marginLeft', 'marginTop']) style[p] = ''; $('size-run').hidden = true; return; }
  const k = density(), fw = Math.min(w, Math.round(PROGRAM[0] * k)), fh = Math.min(h, Math.round(PROGRAM[1] * k)), side = (w - fw) >> 1, above = (h - fh) >> 1;
  Object.assign(style, { flex: 'none', width: fw + 'px', height: fh + 'px', marginLeft: side + 'px', marginTop: above + 'px' }); $('size-run').hidden = h - fh - above < 60 && side < 230; // its key stands beside the program, never on it
}
const inches = () => diagonal() ? `${diagonal()} inch` : 'not set';
function sizeKeys() { for (const id of ['size-run', 'size-list']) $(id).lastElementChild.textContent = 'Screen: ' + inches(); }
function enterProgram() { if (frame && program) { frame.focus(); frame.contentWindow.focus(); } }
function askSize() {
  $('sizes').replaceChildren(...[...SIZES, 0].map(d => { const b = make('button', d ? d + '″' : 'Not sure'); b.type = 'button'; if (d === diagonal()) b.setAttribute('aria-current', 'true'); b.addEventListener('click', () => { known[screenKey()] = d; try { localStorage.setItem('alcms-screens', JSON.stringify(known)); } catch { /* holds until the page is closed */ } leaveSize(); if (open) roomy(); }); return b; }));
  $('later').hidden = diagonal() === undefined; $('size').hidden = false; ($('sizes').querySelector('[aria-current]') ?? $('sizes').children[2]).focus();
}
function leaveSize() { $('size').hidden = true; sizeKeys(); real(); if (open) enterProgram(); else $('size-list').focus(); }
$('size-run').addEventListener('click', askSize); $('size-list').addEventListener('click', askSize); $('later').addEventListener('click', leaveSize); $('size').addEventListener('keydown', e => { if (e.key === 'Escape' && !$('later').hidden) { e.stopPropagation(); leaveSize(); } });
new ResizeObserver(real).observe($('work')); addEventListener('resize', real);
let where = ''; const moved = () => { const now = `${screenKey()} ${devicePixelRatio}`; if (now === where) return; where = now; sizeKeys(); real(); if (open && !hand.matches && diagonal() === undefined && $('size').hidden) askSize(); }; moved(); setInterval(moved, 1000); // the window was moved to another screen
const computer = () => { $('size-list').hidden = hand.matches; }; hand.addEventListener('change', computer); computer(); lay();

// What the program page may use.
window.alcms = {
  load, scaled, hasTools: () => hand.matches,
  leave: () => { const [n, v] = open.split('/'); location.replace(location.href.split('#')[0] + '#' + (v === current(Number(n)) ? '' : n)); }, // the whole address, because the call comes from the frame and a short one would count from there
  revision: () => open.split('/')[1],
  ready: p => { program = p; $('wait').textContent = ''; document.title = p.title; if ($('size').hidden) enterProgram(); },
  failed: async x => { const at = open, why = await trouble(x, 'The program could not be loaded.'); if (at !== open) return; const b = make('button', 'Try again'); b.onclick = () => { const [n, v] = open.split('/'); run(Number(n), v); }; $('wait').replaceChildren(make('p', why), b); }
};

// ---- new revisions -----------------------------------------------------------------------
const latest = async () => (await (await get('version.json?t=' + Date.now(), { cache: 'no-store' })).json()).id;
let next, busy;
/** Loads the newest revision as a whole. The server lets browsers keep the page for ten minutes, so that copy is replaced first. By itself at most once in five minutes, in case the server still hands out the old page. */
async function renew(id, asked) {
  try { const [last, when] = JSON.parse(sessionStorage.getItem('renewed')) ?? []; if (!asked && last === id && Date.now() - when < 300000) return; sessionStorage.setItem('renewed', JSON.stringify([id, Date.now()])); } catch { if (!asked) return; }
  await get(location.href.split('#')[0], { cache: 'reload' }); location.reload(); await new Promise(() => {});
}
async function look() {
  if (busy || !key || document.hidden) return; busy = true;
  try { const id = await latest(); if (id !== version) { if (!open || program?.idle(QUIET)) await renew(id); else { next = id; $('notice').firstElementChild.textContent = 'A new version is ready. Loading it starts the demonstration again.'; $('notice').hidden = false; } } }
  catch { /* offline: try again next time */ } finally { busy = false; }
}

// ---- start ---------------------------------------------------------------------------------
const ask = note => { show('gate'); $('wrong').textContent = note || ''; $('code').focus(); };
async function enter(k) { info = await load('info', k); key = k; list(); route(); }
/** The access code from a whole link. It is taken out of the address at once. */
function codeInAddress() { const given = /^#code=(.+)$/.exec(location.hash)?.[1]; if (!given) return ''; history.replaceState(null, '', location.pathname); try { return decodeURIComponent(given); } catch { return given; } }
/** Opens the list with the code from a whole link, or with the key this device remembers. */
async function begin(given) {
  try { const k = given ? await keyOf(given) : await remembered(); if (k) { await enter(k); if (given) remember(k); } else if (!key) ask(); }
  catch (x) { ask(await trouble(x, 'This access code is not valid any more. Please enter the current one.')); if (given) $('code').value = given; } // Open tries again
}
// A whole link opened in a tab that already shows this page does not load the page again. The browser only reports the new address.
addEventListener('hashchange', () => { const given = codeInAddress(); if (given && !key) { $('wrong').textContent = 'Checking…'; begin(given); } else route(); });
$('ask').addEventListener('submit', async e => {
  e.preventDefault(); $('wrong').textContent = 'Checking…';
  try { const k = await keyOf($('code').value); await enter(k); remember(k); $('code').value = ''; } catch (x) { $('wrong').textContent = await trouble(x, 'This code does not match. Check it and try again.'); $('code').select(); }
});
$('notice').lastElementChild.addEventListener('click', () => { if (next) renew(next, true).catch(() => {}); });
for (const b of ['full', 'big']) { $(b).hidden = !document.fullscreenEnabled; $(b).addEventListener('click', () => { if (document.fullscreenElement) document.exitFullscreen(); else document.documentElement.requestFullscreen().catch(() => {}); }); }
document.addEventListener('fullscreenchange', () => { if (!document.fullscreenElement) grown = false; $('full').textContent = document.fullscreenElement ? 'Leave full screen' : 'Full screen'; });
document.addEventListener('visibilitychange', look); setInterval(look, POLL);

try { const id = await latest(); if (id !== version) await renew(id); } catch { /* offline: what follows says so */ }
await begin(codeInAddress());
