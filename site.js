// The illustration is drawn locally so the interactive preview also works offline.
function drawPoster() {
  const canvas = document.querySelector('canvas');
  const ctx = canvas.getContext('2d');
  const w = canvas.width = 1800;
  const h = canvas.height = 1020;
  let seed = 2027;
  const random = () => (seed = seed * 16807 % 2147483647) / 2147483647;
  for (let i = 0; i < 2600; i++) {
    const x = random() * w, y = random() * h;
    const size = 0.25 + random() ** 7 * 1.7;
    ctx.fillStyle = 'rgba(189,227,255,' + (0.05 + random() * .55) + ')';
    ctx.beginPath();
    ctx.arc(x, y, size, 0, Math.PI * 2);
    ctx.fill();
  }
  const points = [];
  for (let i = 0; i < 160; i++) {
    const x = random() * w, y = random() * h;
    if (x < .55 * w && y > h * .22 && y < h * .68) continue;
    points.forEach(([a,b]) => {
      const d = Math.hypot(x-a, y-b);
      if (d > 190) return;
      ctx.strokeStyle = 'rgba(123,211,251,' + (1 - d / 190) * .34 + ')';
      ctx.beginPath();
      ctx.moveTo(x,y);
      ctx.lineTo(a,b);
      ctx.stroke();
    });
    points.push([x,y]);
    const halo = ctx.createRadialGradient(x,y,0,x,y,14);
    halo.addColorStop(0, '#a1edffac');
    halo.addColorStop(.2, '#5ac9ff50');
    halo.addColorStop(1, '#0854bc00');
    ctx.fillStyle = halo;
    ctx.fillRect(x-14,y-14,28,28);
  }
  const lattice = document.querySelector('.lattice');
  for (let i=0; i<32; i++) {
    const strand = document.createElementNS('http://www.w3.org/2000/svg','use');
    strand.setAttribute('href','#shape');
    strand.setAttribute('transform', 'translate(250 284) rotate(' + i * 1.6 + ') scale(' + (1 - i / 40) + ') translate(-250 -284)');
    strand.setAttribute('stroke', i % 5 === 0 ? '#c4f7ff' : '#5bbaff');
    strand.setAttribute('opacity', .55 - i/96);
    lattice.appendChild(strand);
  }
}

const video = document.querySelector('video');
const poster = document.querySelector('.poster');
const caption = document.querySelector('.caption span');
const view = document.querySelector('#switch-view');
const download = document.querySelector('#download');
const times = document.querySelectorAll('.transcript button');
function showFilm() {
  poster.hidden = true;
  video.hidden = false;
  const length = Number.isFinite(video.duration) ? Math.round(video.duration) : 108;
  caption.textContent = Math.floor(length / 60) + ' min ' + length % 60 + ' sec';
  view.textContent = 'Explore the triangle';
}
const chapters = document.querySelector('.chapters');
const pages = document.querySelector('.scenes').children;
function showPreview() {
  video.pause();
  view.textContent = 'Back to film';
  video.hidden = true;
  chapters.hidden = poster.hidden = false;
  caption.textContent = 'Interactive preview';
}
for (const [index, button] of [...chapters.children].entries()) {
  button.addEventListener('click', () => {
    poster.dataset.scene = index;
    [...chapters.children].forEach((item, i) => {
      item.setAttribute('aria-pressed', i === index);
      pages[i].hidden = i !== index;
    });
  });
}
function unavailable() {
  showPreview();
  download.hidden = view.hidden = true;
  for (const button of times) button.disabled = true;
}
view.addEventListener('click', () => {
  if (video.hidden) showFilm();
  else showPreview();
});
video.addEventListener('error', unavailable);
if (video.error) unavailable();
else view.hidden = false;
for (const button of times) {
  button.addEventListener('click', () => {
    showFilm();
    video.currentTime = Number(button.dataset.time);
    video.scrollIntoView({block: 'center'});
    video.focus({preventScroll: true});
    video.play().catch(() => { if (video.error) unavailable(); });
  });
}

const experiment = document.querySelector('.experiment');
const checks = [...experiment.querySelectorAll('button')];
const [warning, rule] = document.querySelectorAll('.verdict strong');
function decide() {
  const [mo,io,im] = checks.map(button => button.getAttribute('aria-pressed') === 'true');
  warning.textContent = mo && io ? 'True positive' : 'False positive';
  rule.textContent = im ? 'Intent matches' : 'Review the rule';
  const diagnosis = [];
  if (!mo) diagnosis.push('The analyzer’s model disagrees with the code.');
  if (!io) diagnosis.push('The scenario falls outside the intended threat model.');
  if (!im) diagnosis.push('A rule can be too broad and still find real issues. The I–M check leaves the warning verdict unchanged.');
  document.querySelector('.verdict p').textContent = diagnosis.join(' ') || 'All three checks pass. TriGuard keeps the warning.';
}
checks.forEach(button => {
  button.addEventListener('click', () => {
    const passed = button.getAttribute('aria-pressed') === 'false';
    button.setAttribute('aria-pressed', passed);
    button.querySelector('strong').textContent = passed ? 'Pass' : 'Fail';
    decide();
  });
});
decide();
experiment.hidden = false;

const copy = document.querySelector('.citation-head button');
const bib = document.querySelector('pre code');
let reset;
copy.hidden = false;
copy.addEventListener('click', async () => {
  clearTimeout(reset);
  try {
    await navigator.clipboard.writeText(bib.textContent);
    copy.textContent = 'Copied';
  } catch {
    const range = document.createRange();
    range.selectNodeContents(bib);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    copy.textContent = document.execCommand('copy') ? 'Copied' : 'Selected for copying';
  }
  reset = setTimeout(() => { copy.textContent = 'Copy BibTeX'; }, 2200);
});
drawPoster();
