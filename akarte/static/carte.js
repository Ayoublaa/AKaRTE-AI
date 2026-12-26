// Carte : segment > hôte > service. Position calculée, donc identique à chaque ouverture.
const donnees = JSON.parse(document.getElementById('donnees').textContent);
const COULEURS = { elevee: '#B23A2E', moyenne: '#D29A2E', faible: '#6F9A80' };
const FORMES = { elevee: 'diamond', moyenne: 'round-rectangle', faible: 'ellipse' };
const PAS_X = 92, PAS_Y = 66, MARGE = 26, LARGEUR_MAX = 1060;
const colonnes = n => n <= 3 ? n : n <= 8 ? 4 : 5;   // un hôte très chargé s'étale en largeur

const segments = new Map();
donnees.forEach(o => {
  if (!segments.has(o.segment)) segments.set(o.segment, new Map());
  const hotes = segments.get(o.segment);
  if (!hotes.has(o.alias)) hotes.set(o.alias, []);
  hotes.get(o.alias).push(o);
});

// Rangement en étagères : on remplit une ligne, puis on passe à la suivante.
function ranger(blocs, largeurMax, ecart) {
  let x = 0, y = 0, hauteurLigne = 0, largeur = 0;
  blocs.forEach(b => {
    if (x > 0 && x + b.l > largeurMax) { x = 0; y += hauteurLigne + ecart; hauteurLigne = 0; }
    b.x = x; b.y = y;
    x += b.l + ecart; hauteurLigne = Math.max(hauteurLigne, b.h); largeur = Math.max(largeur, x - ecart);
  });
  return { l: largeur, h: y + hauteurLigne };
}

const elements = [];
const blocsSegments = [...segments].map(([nom, hotes]) => {
  const blocs = [...hotes].map(([alias, obs]) => ({
    alias, obs, c: colonnes(obs.length),
    l: Math.max(130, colonnes(obs.length) * PAS_X), h: 60 + Math.ceil(obs.length / colonnes(obs.length)) * PAS_Y }));
  return { nom, exposition: [...hotes.values()][0][0].exposition, blocs, ...ranger(blocs, 5 * PAS_X, MARGE) };
}).sort((a, b) => b.exposition - a.exposition || b.l * b.h - a.l * a.h);
ranger(blocsSegments, LARGEUR_MAX, 92);

blocsSegments.forEach((seg, s) => {
  elements.push({ data: { id: 's' + s, nom: `${seg.nom} · exposition ${seg.exposition}/3`, type: 'segment' } });
  seg.blocs.forEach(b => {
    const cx = seg.x + b.x + b.l / 2, haut = seg.y + b.y + 15;
    elements.push({ data: { id: b.alias, parent: 's' + s, type: 'hote', nom: (b.obs[0].nom || b.obs[0].ip).split('.exemple')[0], obs: b.obs },
                    position: { x: cx, y: haut } });
    b.obs.forEach((o, i) => {
      const rangee = Math.floor(i / b.c), dansRangee = Math.min(b.c, b.obs.length - rangee * b.c);
      elements.push({ data: { id: o.uid, parent: 's' + s, type: 'service', nom: `${o.service || '?'}\n${o.port}`,
                              couleur: COULEURS[o.niveau], forme: FORMES[o.niveau], obs: [o] },
                      position: { x: cx + (i % b.c - (dansRangee - 1) / 2) * PAS_X, y: haut + 64 + rangee * PAS_Y } });
      // Un trait par service de la première rangée : les suivants sont rangés dessous, sans croisement.
      if (!rangee) elements.push({ data: { id: 'l' + o.uid, source: b.alias, target: o.uid } });
    });
  });
});

const cy = cytoscape({
  container: document.getElementById('graphe'), elements, layout: { name: 'preset', padding: 24 },
  minZoom: 0.2, maxZoom: 2.5, autoungrabify: true,
  style: [
    { selector: 'node', style: { label: 'data(nom)', color: '#1D2622', 'font-family': 'Inter, sans-serif', 'text-wrap': 'wrap' } },
    { selector: '[type="segment"]', style: { shape: 'round-rectangle', 'background-color': '#EEF2EF', 'background-opacity': 1, 'border-width': 1, 'border-color': '#C9D3CC', padding: 22, 'font-size': 18, 'font-weight': 600, 'text-valign': 'top', 'text-margin-y': -8 } },
    { selector: '[type="hote"]', style: { shape: 'round-rectangle', width: 'label', height: 28, padding: 7, 'background-color': '#1F4A3D', color: '#FFFFFF', 'border-width': 1, 'border-color': '#16302A', 'font-size': 16, 'font-weight': 600, 'text-valign': 'center' } },
    { selector: '[type="service"]', style: { shape: 'data(forme)', width: 22, height: 22, 'background-color': 'data(couleur)', 'font-size': 14, 'text-valign': 'bottom', 'text-margin-y': 4 } },
    { selector: 'edge', style: { width: 1, 'line-color': '#B7C3BB', 'curve-style': 'straight' } },
    { selector: '.efface', style: { opacity: .12 } },
    { selector: 'node:selected', style: { 'border-width': 4, 'border-color': '#1D2622' } },
    { selector: '[type="service"]:selected', style: { width: 30, height: 30, 'font-weight': 700 } },
  ],
});
window.carte = cy;

const detail = document.getElementById('detail');
const ligne = (nom, valeur) => {
  const dt = document.createElement('dt'), dd = document.createElement('dd');
  dt.textContent = nom; dd.textContent = valeur; return [dt, dd];
};
const montrer = noeud => {
  const obs = noeud.data('obs'), o = obs[0], titre = document.createElement('h2');
  detail.replaceChildren(titre);
  if (noeud.data('type') === 'hote') {
    titre.textContent = o.nom || o.ip;
    const dl = document.createElement('dl'); dl.className = 'fiche';
    dl.append(...ligne('Adresse', `${o.ip} (${o.alias})`), ...ligne('Segment', o.segment), ...ligne('Services exposés', String(obs.length)));
    detail.append(dl);
  } else {
    titre.textContent = `${o.service || 'inconnu'} · ${o.port}/${o.proto}`;
    const dl = document.createElement('dl'), lien = document.createElement('a'); dl.className = 'fiche';
    dl.append(...ligne('Hôte', `${o.nom || o.ip} (${o.ip})`), ...ligne('Version observée', [o.produit, o.version].filter(Boolean).join(' ') || 'non identifiée'),
      ...ligne('Pourquoi cette priorité', `Score ${o.score}/9. ${o.justification}`), ...ligne('Recommandation', o.recommandation));
    lien.href = '/preuve/' + Number(o.uid.slice(4)); lien.className = 'bouton'; lien.textContent = 'Voir la preuve';
    detail.append(dl, lien);
  }
};
cy.on('tap', 'node[type != "segment"]', e => montrer(e.target));

function choisir(noeud) {
  cy.elements().unselect(); noeud.select(); montrer(noeud);
  const p = noeud.renderedPosition(), marge = 40;
  if (p.x < marge || p.y < marge || p.x > cy.width() - marge || p.y > cy.height() - marge) cy.center(noeud);
}

function filtrer() {
  const niveaux = new Set([...document.querySelectorAll('[data-niveau]:checked')].map(c => c.value));
  const mot = document.getElementById('cherche').value.trim().toLowerCase();
  const segment = document.getElementById('segment').value;
  let visibles = 0;
  cy.nodes('[type="service"]').forEach(n => {
    const o = n.data('obs')[0];
    const texte = [o.service, o.port, o.nom, o.ip, o.produit, o.segment].join(' ').toLowerCase();
    const cache = !niveaux.has(o.niveau) || !texte.includes(mot) || (segment && o.segment !== segment);
    visibles += !cache;
    n.toggleClass('efface', cache); n.connectedEdges().toggleClass('efface', cache);
  });
  document.getElementById('compte').textContent = visibles;
  document.getElementById('aucun').hidden = visibles > 0;
}
document.querySelectorAll('[data-niveau]').forEach(c => c.addEventListener('change', filtrer));
document.getElementById('cherche').addEventListener('input', filtrer);
document.getElementById('segment').addEventListener('change', filtrer);
const zoomer = facteur => cy.zoom({ level: cy.zoom() * facteur, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
const recentrer = () => cy.fit(undefined, 24);
document.getElementById('plus').addEventListener('click', () => zoomer(1.25));
document.getElementById('moins').addEventListener('click', () => zoomer(0.8));
document.getElementById('recentrer').addEventListener('click', recentrer);

document.getElementById('graphe').addEventListener('keydown', e => {
  const visibles = cy.nodes('[type="service"]').not('.efface').toArray();
  const actuel = visibles.findIndex(n => n.selected());
  const pas = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
  if (pas && visibles.length) {
    choisir(visibles[actuel < 0 ? (pas > 0 ? 0 : visibles.length - 1) : (actuel + pas + visibles.length) % visibles.length]);
  } else if (e.key === 'Enter' && actuel >= 0) {
    detail.querySelector('a.bouton').click();
  } else if (e.key === '+' || e.key === '=') { zoomer(1.25);
  } else if (e.key === '-') { zoomer(0.8);
  } else return;
  e.preventDefault();
});

filtrer();
const demande = cy.getElementById(decodeURIComponent(location.hash.slice(1)));   // lien « Voir sur la carte »
if (demande.nonempty()) choisir(demande);
