(() => {
  'use strict';
  const form = document.getElementById('form-ips');
  if (!form) return;
  const caixas = () => [...form.querySelectorAll('input[name="ips[]"]')];
  const contagem = document.getElementById('contagem');
  const atualizar = () => {
    const n = caixas().filter(c => c.checked).length;
    contagem.textContent = n ? `${n} selecionado(s)` : 'nenhum selecionado';
  };
  form.addEventListener('change', atualizar);
  document.getElementById('todos').addEventListener('change', e => { caixas().forEach(c => { c.checked = e.target.checked; }); atualizar(); });
  atualizar();

  document.getElementById('copiar').addEventListener('click', async () => {
    const marcadas = caixas().filter(c => c.checked);
    let ips = marcadas.map(c => c.value);
    const comp = marcadas.filter(c => c.dataset.compartilhado).length;
    if (!ips.length) { contagem.textContent = 'Selecione pelo menos um IP.'; return; }
    if (document.getElementById('agrupar').checked) {
      const faixas = {};
      ips.forEach(ip => { const m = ip.match(/^(\d+\.\d+\.\d+)\.\d+$/); if (m) (faixas[m[1]] = faixas[m[1]] || []).push(ip); });
      const agrupados = new Set();
      Object.entries(faixas).forEach(([f, lista]) => { if (lista.length >= 3) lista.forEach(ip => agrupados.add(ip)); });
      ips = ips.filter(ip => !agrupados.has(ip));
      Object.entries(faixas).forEach(([f, lista]) => { if (lista.length >= 3) ips.push(`${f}.*`); });
    }
    let aviso = ips.length > 500 ? ' Atenção: só os primeiros 500 foram copiados (limite do Google Ads por campanha).' : '';
    if (comp) aviso += ` ⚠ ${comp} deles parecem IP compartilhado (celular/CGNAT): bloquear pode barrar clientes reais.`;
    const texto = ips.slice(0, 500).join('\n');
    const saida = document.getElementById('saida');
    saida.value = texto;
    try {
      await navigator.clipboard.writeText(texto);
      contagem.textContent = `${Math.min(ips.length, 500)} linha(s) copiada(s). Cole em Exclusões de IP.${aviso}`;
    } catch {
      saida.hidden = false; saida.select();
      contagem.textContent = `Copie o texto abaixo (Ctrl+C).${aviso}`;
    }
  });
})();
document.querySelectorAll('tr.clicavel').forEach(tr => tr.addEventListener('click', e => {
  if (!e.target.closest('a')) location.href = tr.dataset.href;
}));
(() => {
  const b = document.getElementById('copiar-script');
  if (!b) return;
  b.addEventListener('click', async () => {
    const t = document.getElementById('script');
    try { await navigator.clipboard.writeText(t.value); } catch { t.select(); document.execCommand('copy'); }
    document.getElementById('script-ok').textContent = 'Script copiado. Agora cole no Google Ads.';
  });
})();
(() => {
  const g = document.getElementById('grafico'), dica = document.getElementById('dica-grafico');
  if (!g || !dica) return;
  g.querySelectorAll('g.dia title').forEach(t => t.remove()); // usa a caixa própria no lugar da dica lenta do navegador
  const mostrar = dia => {
    const d = dia.dataset;
    dica.innerHTML = '';
    const linha = (txt, cls) => { const p = document.createElement('div'); p.textContent = txt; if (cls) p.className = cls; dica.appendChild(p); };
    linha(d.data, 'dg-data');
    linha(`${d.total} clique(s) do anúncio`);
    linha(`${d.susp} suspeito(s)`, 'dg-susp');
    linha(`${d.conv} conversão(ões)`, 'dg-conv');
    dica.hidden = false;
    const caixa = g.getBoundingClientRect(), barra = dia.querySelector('.alvo').getBoundingClientRect();
    let x = barra.left + barra.width / 2 - caixa.left - dica.offsetWidth / 2;
    x = Math.max(4, Math.min(x, caixa.width - dica.offsetWidth - 4));
    dica.style.left = x + 'px';
    dica.style.top = (barra.top - caixa.top + 4) + 'px';
  };
  g.querySelectorAll('g.dia').forEach(dia => {
    dia.addEventListener('mouseenter', () => mostrar(dia));
    dia.addEventListener('focus', () => mostrar(dia));
    dia.addEventListener('click', () => mostrar(dia));
  });
  g.querySelector('svg').addEventListener('mouseleave', () => { dica.hidden = true; });
})();
