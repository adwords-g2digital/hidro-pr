/* Hidro PR — mede tempo na página e interações para o monitor antifraude (finalidade: segurança/LGPD). */
(() => {
  'use strict';
  const id = window.HV_ID;
  if (!id) return;
  let interacoes = 0, rolagem = 0, wa = 0, tel = 0, form = 0, envios = 0;
  const medirRolagem = () => {
    const h = document.documentElement;
    const p = Math.round(((scrollY + innerHeight) / Math.max(h.scrollHeight, 1)) * 100);
    if (p > rolagem) rolagem = Math.min(p, 100);
  };
  const dados = () => JSON.stringify({
    id, d: Math.round(performance.now()), i: interacoes, s: rolagem, wa, tel, form,
    wd: navigator.webdriver ? 1 : 0,
    w: `${screen.width}x${screen.height}`,
    tz: (Intl.DateTimeFormat().resolvedOptions().timeZone || ''),
    lang: navigator.language || ''
  });
  const enviar = () => {
    if (envios++ > 80) return;
    const corpo = dados();
    if (navigator.sendBeacon && navigator.sendBeacon('/coleta.php', new Blob([corpo], { type: 'text/plain' }))) return;
    fetch('/coleta.php', { method: 'POST', body: corpo, keepalive: true, credentials: 'omit' }).catch(() => {});
  };
  ['pointerdown', 'keydown', 'touchstart'].forEach(ev =>
    addEventListener(ev, () => { interacoes++; }, { passive: true, capture: true }));
  let rolou = false;
  addEventListener('scroll', () => { medirRolagem(); if (!rolou && scrollY > 50) { rolou = true; interacoes++; } }, { passive: true });
  document.addEventListener('click', e => {
    const a = e.target.closest && e.target.closest('a');
    if (!a) return;
    const href = a.getAttribute('href') || '';
    if (/wa\.me|whatsapp/i.test(href)) wa++;
    else if (href.startsWith('tel:')) tel++;
    else return;
    enviar();
  }, true);
  document.addEventListener('submit', () => { form++; enviar(); }, true);
  medirRolagem();
  enviar();
  setTimeout(enviar, 3000);
  let ticks = 0;
  const timer = setInterval(() => {
    if (document.visibilityState === 'visible') enviar();
    if (++ticks >= 40) clearInterval(timer); // até ~10 minutos
  }, 15000);
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden') enviar(); });
  addEventListener('pagehide', enviar);
})();
