// Le disque d'exemple : les restes orange partent, les fichiers personnels refusent.
const disque = document.querySelector('[data-disque]');
const restes = [...disque.querySelectorAll('[data-mo]')];
const total = disque.querySelector('[data-total]');
const dit = disque.querySelector('[data-dit]');
const nettoie = disque.querySelector('[data-nettoie]');
const calme = matchMedia('(prefers-reduced-motion: reduce)').matches;

const taille = mo => mo >= 1024 ? `${(mo / 1024).toFixed(1).replace('.', ',')} Go` : `${mo} Mo`;
const poids = dans => [...dans.querySelectorAll('[data-mo]:not(:disabled)')].reduce((s, b) => s + +b.dataset.mo, 0);
const reste = () => poids(disque);
const tout = reste();
const libre = disque.querySelector('[data-libre]');

// La surface de chaque bloc suit sa taille ; ce qui part devient de la place libre.
function range() {
  const mo = reste();
  restes.forEach(b => b.style.setProperty('--p', b.disabled ? 0 : b.dataset.mo));
  disque.querySelectorAll('.rang, .pile').forEach(e => { e.style.setProperty('--p', poids(e)); e.classList.toggle('parti', !poids(e)); });
  libre.style.setProperty('--p', tout - mo);
  libre.textContent = mo < tout ? `${taille(tout - mo)} libres` : '';
  total.textContent = mo ? `${taille(mo)} de restes` : `${taille(tout)} récupérés`;
  disque.classList.toggle('vide', !mo);
  nettoie.textContent = mo ? 'Nettoyer' : 'Recommencer';
  if (!mo) dit.textContent = 'Photos, documents, mots de passe et jeux : toujours là.';
}
range();

function part(b) {
  b.disabled = true;
  dit.textContent = `${b.firstChild.textContent} : ${taille(+b.dataset.mo)} de plus.`;
  range();
}

restes.forEach(b => b.addEventListener('click', () => part(b)));

nettoie.addEventListener('click', () => {
  if (!reste()) {
    restes.forEach(b => { b.disabled = false; });
    dit.textContent = 'Clique sur un reste orange pour le faire partir.';
    return range();
  }
  restes.filter(b => !b.disabled).forEach((b, i) => setTimeout(() => b.disabled || part(b), calme ? 0 : i * 170));
});

disque.querySelector('[data-gardes]').addEventListener('click', e => {
  const b = e.target.closest('button');
  if (!b) return;
  dit.textContent = `${b.textContent} : Optimiseur n'y touche pas.`;
  if (!calme) b.animate([{ transform: 'none' }, { transform: 'translateX(-5px)' }, { transform: 'translateX(5px)' }, { transform: 'translateX(-3px)' }, { transform: 'none' }], 260);
});
