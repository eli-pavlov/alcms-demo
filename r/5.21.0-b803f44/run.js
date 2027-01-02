// Opens one of the programs inside run.html: p is the variant, v an earlier version of it. Without v it is the latest. The programs are plain JavaScript modules (app/). They show the designs, so the server only has them encrypted.
// shell.js in the page around this one has the key and hands them over as { file name: source text }. Each becomes a module again here.
const shell = parent !== self && parent.alcms, asked = new URLSearchParams(location.search), n = Number(asked.get('p')) || 1, v = asked.get('v');
CanvasRenderingContext2D.prototype.roundRect ??= function (x, y, w, h, r) { r = Math.min(r, w / 2, h / 2); this.moveTo(x + r, y); this.arcTo(x + w, y, x + w, y + h, r); this.arcTo(x + w, y + h, x, y + h, r); this.arcTo(x, y + h, x, y, r); this.arcTo(x, y, x + w, y, r); this.closePath(); }; // for browsers from before 2023
if (!shell) location.replace('../../');
else try {
  const files = await shell.load(v ? 'app-' + v : 'app'), made = {};
  const address = file => made[file] ??= URL.createObjectURL(new Blob([files[file].replace(/from '\.\/([\w-]+\.js)'/g, (_, f) => `from '${address(f)}'`)], { type: 'text/javascript' })); // imports lead to the addresses made here
  window.program = await (await import(address('page.js'))).start(n, shell); Object.values(made).forEach(URL.revokeObjectURL); shell.ready(window.program);
} catch (e) { console.error(e); shell.failed(e); }
