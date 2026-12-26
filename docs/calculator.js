'use strict';
const byId = id => document.getElementById(id);
const profiles = {
  'ML-DSA-87': [4627, 2592],
  'ML-DSA-65': [3309, 1952],
  'ML-DSA-44': [2420, 1312],
  'Ed25519': [64, 32]
};
const fields = ['slot', 'payload', 'extra'].map(byId),
  buttons = Array.from(document.querySelectorAll('[data-size]'));
const fmt = n => n.toLocaleString('en-US');

function calculate() {
  const numbers = fields.map(el => {
    const ok = /^[0-9]{1,10}$/.test(el.value) && Number(el.value) <= 1_000_000_000;
    el.setAttribute('aria-invalid', String(!ok));
    return ok ? Number(el.value) : NaN
  });
  const [slot, payload, extra] = numbers, invalid = numbers.some(Number.isNaN);
  buttons.forEach(b => b.setAttribute('aria-pressed', String(Number(b.dataset.size) === slot)));
  byId('result').hidden = invalid;
  byId('error').hidden = !invalid;
  if (invalid) return;
  const [sig, key] = profiles[byId('alg').value], need = sig + extra, margin = slot - need, fit = margin >= 0;
  byId('status').textContent = fit ? 'FITS' : 'DOES NOT FIT';
  byId('result').classList.toggle('fit', fit);
  byId('margin').textContent = fmt(Math.abs(margin)) + (fit ? ' B free' : ' B short');
  byId('allocation').textContent = fmt(need) + ' / ' + fmt(slot) + ' B';
  byId('total').textContent = fmt(payload + need) + ' / ' + fmt(payload + slot) + ' B';
  byId('key').textContent = fmt(key) + ' B';
  byId('note').textContent = margin === 0 ? 'Exact fit. No room remains for additional overhead.' : '';
  byId('used').setAttribute('width', String(100 * Math.min(need, slot) / Math.max(need, slot)));
}
buttons.forEach(b => b.addEventListener('click', () => {
  byId('slot').value = b.dataset.size;
  calculate()
}));
[...fields, byId('alg')].forEach(el => el.addEventListener('input', calculate));
byId('reset').addEventListener('click', () => {
  fields.forEach(el => el.value = el.defaultValue);
  byId('alg').selectedIndex = 0;
  calculate()
});
calculate();
