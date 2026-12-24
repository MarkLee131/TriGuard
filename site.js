// With preload="none", native volume controls can stay disabled until playback.
const film = document.querySelector('#film video');
const start = document.querySelector('.film-start');
const play = start.querySelector('.play');
const sound = start.querySelector('.sound');
sound.addEventListener('click', () => {
  film.muted = !film.muted;
  sound.setAttribute('aria-pressed', String(!film.muted));
  sound.title = film.muted ? 'Unmute' : 'Mute';
  play.setAttribute('aria-label', film.muted ? 'Play muted' : 'Play with sound');
});
play.addEventListener('click', () => {
  start.hidden = true;
  film.controls = true;
  film.focus({preventScroll: true});
  film.play().catch(() => {
    // Leave native controls available for retry or a media error.
  });
});
film.controls = false;
start.hidden = false;

const experiment = document.querySelector('.experiment');
const checks = [...experiment.querySelectorAll('button')];
const [warning, rule] = document.querySelectorAll('.verdict strong');
function decide() {
  const [mo,io,im] = checks.map(button => button.getAttribute('aria-pressed') === 'true');
  warning.textContent = mo && io ? 'True positive' : 'False positive';
  rule.textContent = im ? 'Intent matches' : 'Review the rule';
  let reason;
  if (mo && !io && !im) {
    reason = 'In Dubbo, CodeQL matched the name “EC”. The rule was too broad to distinguish this safe use from a weak one.';
  } else if (!mo) {
    reason = 'The code does not match the pattern the analyzer reported.';
  } else if (!io) {
    reason = 'The code matches the pattern, but the risk is absent here.';
  } else {
    reason = im ? 'The code matches the pattern and the risk is present.'
                : 'The risk is real here even though the rule needs review.';
  }
  document.querySelector('.verdict p').textContent = reason;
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
