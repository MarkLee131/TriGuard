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
