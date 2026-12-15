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
