/* Hidro PR — melhoria progressiva: links e conteúdo funcionam sem JavaScript. */
(() => {
  'use strict';
  // Carrega o mapa somente ao se aproximar da área de contato.
  // O fallback noscript mantém o mapa disponível sem JavaScript.
  document.querySelectorAll('iframe[data-src]').forEach(frame => {
    const load = () => {
      frame.src = frame.getAttribute('data-src');
      frame.removeAttribute('data-src');
    };
    if (typeof IntersectionObserver === 'undefined') { load(); return; }
    const observer = new IntersectionObserver(entries => {
      if (entries.some(entry => entry.isIntersecting)) {
        load();
        observer.disconnect();
      }
    }, { rootMargin: '600px 0px' });
    observer.observe(frame);
  });
  const phone = document.querySelector('a[href^="tel:"]').getAttribute('href').replace(/\D/g, '');
  const greeting = 'Olá, vim pelo site e preciso de desentupimento em Londrina. Pode me ajudar?';
  document.querySelectorAll('a.js-wa').forEach(link => {
    link.href = `https://wa.me/${phone}?text=${encodeURIComponent(greeting)}`;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
  });
  const header = document.getElementById('header');
  let ticking = false;
  const updateHeader = () => {
    if (ticking) return;
    ticking = true;
    requestAnimationFrame(() => { header.classList.toggle('scrolled', scrollY > 30); ticking = false; });
  };
  addEventListener('scroll', updateHeader, { passive: true });
  updateHeader();
  const button = document.getElementById('hamburger');
  const nav = document.getElementById('nav');
  const mobile = matchMedia('(max-width: 920px)');
  function setMenu(open, restoreFocus = false) {
    open = open && mobile.matches;
    nav.classList.toggle('open', open);
    button.classList.toggle('open', open);
    button.setAttribute('aria-expanded', String(open));
    button.setAttribute('aria-label', open ? 'Fechar menu' : 'Abrir menu');
    document.body.classList.toggle('menu-open', open);
    nav.inert = mobile.matches && !open;
    if (restoreFocus) button.focus();
  }
  button.addEventListener('click', () => setMenu(!nav.classList.contains('open')));
  nav.querySelectorAll('a').forEach(link => link.addEventListener('click', () => setMenu(false)));
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && nav.classList.contains('open')) setMenu(false, true);
  });
  document.addEventListener('click', event => {
    if (!header.contains(event.target)) setMenu(false);
  });
  mobile.addEventListener('change', () => setMenu(false));
  setMenu(false);
  const form = document.getElementById('contact-form');
  const tel = document.getElementById('f-tel');
  tel.addEventListener('input', () => {
    const digits = tel.value.replace(/\D/g, '').slice(0, 11);
    const split = digits.length > 10 ? 7 : 6;
    tel.value = digits.length > 6 ? `(${digits.slice(0,2)}) ${digits.slice(2,split)}-${digits.slice(split)}` : digits.length > 2 ? `(${digits.slice(0,2)}) ${digits.slice(2)}` : digits ? `(${digits}` : '';
    tel.setCustomValidity('');
  });
  form.addEventListener('submit', event => {
    event.preventDefault();
    const name = document.getElementById('f-nome');
    if (!name.value.trim()) { name.value = ''; name.reportValidity(); return; }
    if (!/^[1-9]\d{9,10}$/.test(tel.value.replace(/\D/g, ''))) {
      tel.setCustomValidity('Informe DDD e telefone com 10 ou 11 dígitos.'); tel.reportValidity(); return;
    }
    if (!form.reportValidity()) return;
    const problem = document.getElementById('f-problema').value;
    const details = document.getElementById('f-msg').value.trim();
    const message = `Olá, vim pelo site e preciso de atendimento.\n\nNome: ${name.value.trim()}\nTelefone: ${tel.value}\nTipo de problema: ${problem}\nDetalhes: ${details}\n\nPode informar o orçamento e a disponibilidade?`;
    location.assign(`https://wa.me/${phone}?text=${encodeURIComponent(message)}`);
  });
  form.hidden = false;
  document.getElementById('year').textContent = new Date().getFullYear();
})();
