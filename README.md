# Hidro PR — site + painel antifraude de cliques

Site da Desentupidora Hidro PR (Londrina) com monitor de cliques inválidos.

- `public_html/` é exatamente o que vai para a pasta `public_html` do cPanel.
- A página inicial passa por `index.php`, que registra a visita (IP, origem, aparelho) num banco **SQLite criado sozinho**
  em `../hidropr-antifraude-dados/` (fora da área pública). Não há banco MySQL nem instalação.
- `antifraude.js` + `coleta.php` medem tempo na página, rolagem e cliques em WhatsApp/ligar.
- Painel privado: `https://hidroprdesentupidora.com.br/admin` (usuário `hidropr`; senha definida em `admin/config.php` como hash e trocável no painel).
- Localização aproximada dos IPs: base gratuita [DB-IP Lite](https://db-ip.com) (CC BY 4.0) guardada em `~/hidropr-geo/` no servidor e atualizada todo mês pela publicação automática (dia 3). Leitura com `admin/vendor/MaxMind` (Apache 2.0). Nenhum IP é enviado a terceiros.
- Dono do IP (DB-IP ASN Lite) e faixas de datacenter/VPN ([X4BNet/lists_vpn](https://github.com/X4BNet/lists_vpn), MIT) também ficam em `~/hidropr-geo/`, renovados todo mês.
- Exclusão automática: script do Google Ads (modelo em `admin/script-modelo.php`, mostrado com o código secreto na aba Exclusão automática) chama `admin/api.php` a cada hora.
- Visitas são apagadas após 90 dias (LGPD). Política em `politica-de-privacidade.html`.

## Publicação

Cada alteração na branch `main` dentro de `public_html/` publica sozinha por FTPS (GitHub Actions, `.github/workflows/publicar.yml`).
Também dá para publicar na mão em **Actions › Publicar no cPanel › Run workflow**.

Necessário uma única vez: segredo `FTP_PASSWORD` em **Settings › Secrets and variables › Actions**.
Opcionais (variáveis): `FTP_HOST`, `FTP_USER`, `FTP_DIR` (padrão `public_html`).
