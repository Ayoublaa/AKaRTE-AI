// Précision, rappel, F1 et accord sur les priorités : un groupe par mesure, une couleur fixe par approche.
const resultats = JSON.parse(document.getElementById('donnees').textContent);
const TEINTES = { A: '#7A817D', B: '#C08A1E', C: '#0F7A50' };
const pourcent = v => v === null ? 'non calculable' : (v * 100).toFixed(1).replace('.', ',') + ' %';
Chart.defaults.color = '#55615B';
Chart.defaults.font.family = 'Inter, sans-serif';
Chart.defaults.font.size = 13;
new Chart(document.getElementById('qualite'), {
  type: 'bar',
  data: { labels: ['Précision', 'Rappel', 'F1', 'Accord priorité'],
          datasets: resultats.map(r => ({ label: r.nom, data: [r.precision, r.rappel, r.f1, r.accord],
            backgroundColor: TEINTES[r.approche], borderRadius: 4, maxBarThickness: 44, borderSkipped: 'bottom' })) },
  options: { maintainAspectRatio: false, animation: { duration: matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 400 },
    scales: { y: { min: 0, max: 1.08, border: { display: false }, grid: { color: '#E3E8E4' },
                   ticks: { stepSize: .25, callback: v => v <= 1 ? Math.round(v * 100) + ' %' : '' } },
              x: { grid: { display: false } } },
    plugins: { legend: { position: 'top', align: 'start', labels: { boxWidth: 12, boxHeight: 12 } },
               tooltip: { callbacks: { label: c => `${c.dataset.label} : ${pourcent(c.raw)}` } } } },
  plugins: [{ id: 'valeurs', afterDatasetsDraw(chart) {
    const { ctx } = chart; ctx.save(); ctx.fillStyle = '#1D2622'; ctx.textAlign = 'center'; ctx.font = '12px Inter, sans-serif';
    chart.data.datasets.forEach((d, i) => chart.getDatasetMeta(i).data.forEach((b, j) => {
      if (d.data[j] !== null) ctx.fillText(Math.round(d.data[j] * 100) + ' %', b.x, b.y - 6); }));
    ctx.restore(); } }],
});
