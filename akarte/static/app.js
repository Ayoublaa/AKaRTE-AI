// Comportements communs : envoi automatique des listes, filtre de tableau, copie.
document.querySelectorAll('[data-envoi-auto]').forEach(s =>
  s.addEventListener('change', () => s.form.submit()));

document.querySelectorAll('[data-filtres]').forEach(zone => {
  const table = document.querySelector(zone.dataset.filtres), lignes = [...table.querySelectorAll('tbody tr')];
  const mot = zone.querySelector('[data-mot]'), criteres = [...zone.querySelectorAll('[data-critere]')];
  const appliquer = () => {
    const texte = mot.value.trim().toLowerCase();
    let n = 0;
    lignes.forEach(l => {
      l.hidden = !l.textContent.toLowerCase().includes(texte)
        || criteres.some(c => c.value && l.dataset[c.dataset.critere] !== c.value);
      n += !l.hidden;
    });
    zone.querySelector('[data-compte]').textContent = n;
    table.hidden = !n;
    table.parentElement.querySelector('[data-aucun]').hidden = n > 0;
  };
  zone.addEventListener('input', appliquer);
  zone.querySelector('[data-effacer]').addEventListener('click', () => {
    mot.value = ''; criteres.forEach(c => { c.value = ''; }); appliquer(); mot.focus();
  });
  appliquer();   // le navigateur peut avoir gardé des valeurs après un retour en arrière
});

const ecarts = document.getElementById('ecarts');
if (ecarts) ecarts.addEventListener('change', () =>
  document.querySelectorAll('#comparaison tbody tr').forEach(l => {
    l.hidden = ecarts.checked && !('ecart' in l.dataset); }));

document.querySelectorAll('[data-copier]').forEach(bouton =>
  bouton.addEventListener('click', async () => {
    const zone = document.querySelector(bouton.dataset.copier);
    zone.select();
    try { await navigator.clipboard.writeText(zone.value); bouton.textContent = 'Copié'; }
    catch { bouton.textContent = 'Texte sélectionné : Ctrl+C'; }
  }));
