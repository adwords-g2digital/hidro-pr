<?php
/** Hidro PR — painel antifraude de cliques (privado). */
declare(strict_types=1);
require __DIR__ . '/lib.php';

header('X-Robots-Tag: noindex, nofollow');
header('Cache-Control: no-store');
header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'");
header('X-Frame-Options: DENY');

$https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['SERVER_PORT'] ?? '') == 443);
session_name('hidropr_admin');
session_set_cookie_params(['lifetime' => 0, 'path' => '/admin', 'secure' => $https, 'httponly' => true, 'samesite' => 'Strict']);
session_start();
if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(16));

$cfg = require __DIR__ . '/config.php';
try {
    hv_db();
} catch (Throwable $e) {
    http_response_code(500);
    exit('O monitor não conseguiu criar o banco de dados: ' . h($e->getMessage()));
}
hv_q('CREATE TABLE IF NOT EXISTS usuarios (usuario TEXT PRIMARY KEY, senha_hash TEXT NOT NULL, criado_ts INTEGER NOT NULL)');
$principal = $cfg['usuario'];

/** Hash da senha do usuário, ou null se ele não existir. O principal fica em config.php (ou na senha trocada pelo painel). */
function hash_do_usuario(string $u, array $cfg): ?string
{
    if (hash_equals($cfg['usuario'], $u)) {
        return hv_q("SELECT valor FROM ajustes WHERE chave='senha_hash'")->fetchColumn() ?: $cfg['senha_hash'];
    }
    $h = hv_q('SELECT senha_hash FROM usuarios WHERE usuario=?', [$u])->fetchColumn();
    return $h ?: null;
}

$eu = (string)($_SESSION['usuario'] ?? (!empty($_SESSION['ok']) ? $principal : ''));
$logado = !empty($_SESSION['ok']) && ($_SESSION['ua'] ?? '') === ($_SERVER['HTTP_USER_AGENT'] ?? '')
    && $eu !== '' && hash_do_usuario($eu, $cfg) !== null; // usuário removido perde o acesso na hora
$ehPrincipal = $logado && hash_equals($principal, $eu);
$msg = '';
$erro = '';

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    if (!hash_equals($_SESSION['csrf'], (string)($_POST['csrf'] ?? ''))) {
        http_response_code(400);
        exit('Sessão expirada. Volte e recarregue a página.');
    }
    $acao = (string)($_POST['acao'] ?? '');
    if ($acao === 'entrar') {
        $ip = hv_ip();
        $falhas = (int)hv_q('SELECT COUNT(*) FROM tentativas WHERE ip=? AND ts > ?', [$ip, time() - 900])->fetchColumn();
        $u = strtolower(trim((string)($_POST['usuario'] ?? '')));
        $hash = $u !== '' ? hash_do_usuario($u, $cfg) : null;
        if ($falhas >= 8) {
            $erro = 'Muitas tentativas. Aguarde 15 minutos.';
        } elseif ($hash !== null && password_verify((string)($_POST['senha'] ?? ''), $hash)) {
            session_regenerate_id(true);
            $_SESSION['ok'] = 1;
            $_SESSION['usuario'] = $u;
            $_SESSION['ua'] = $_SERVER['HTTP_USER_AGENT'] ?? '';
            hv_q('DELETE FROM tentativas WHERE ip=?', [$ip]);
            header('Location: ./');
            exit;
        } else {
            hv_q('INSERT INTO tentativas (ip, ts) VALUES (?,?)', [$ip, time()]);
            usleep(600000);
            $erro = 'Usuário ou senha incorretos.';
        }
    } elseif ($logado) {
        $ips = array_values(array_filter(array_map('trim', (array)($_POST['ips'] ?? [])), fn($i) => (bool)filter_var($i, FILTER_VALIDATE_IP)));
        if ($acao === 'sair') {
            $_SESSION = [];
            session_destroy();
            header('Location: ./');
            exit;
        } elseif ($acao === 'marcar' && $ips) {
            foreach ($ips as $i) hv_q('INSERT OR IGNORE INTO excluidos (ip, ts) VALUES (?,?)', [$i, time()]);
            $msg = count($ips) . ' IP(s) marcados como já excluídos no Google Ads.';
        } elseif ($acao === 'desmarcar' && $ips) {
            foreach ($ips as $i) hv_q('DELETE FROM excluidos WHERE ip=?', [$i]);
            $msg = count($ips) . ' IP(s) desmarcados.';
        } elseif ($acao === 'senha') {
            $nova = (string)($_POST['nova'] ?? '');
            if (!password_verify((string)($_POST['atual'] ?? ''), (string)hash_do_usuario($eu, $cfg))) $erro = 'Senha atual incorreta.';
            elseif (strlen($nova) < 10) $erro = 'A nova senha precisa ter pelo menos 10 caracteres.';
            else {
                $novoHash = password_hash($nova, PASSWORD_DEFAULT);
                if ($ehPrincipal) hv_q("INSERT OR REPLACE INTO ajustes (chave, valor) VALUES ('senha_hash', ?)", [$novoHash]);
                else hv_q('UPDATE usuarios SET senha_hash=? WHERE usuario=?', [$novoHash, $eu]);
                $msg = 'Senha alterada.';
            }
        } elseif ($acao === 'criar_usuario' && $ehPrincipal) {
            $u = strtolower(trim((string)($_POST['novo_usuario'] ?? '')));
            $senha = (string)($_POST['nova_senha'] ?? '');
            if (!preg_match('/^[a-z0-9._-]{3,40}$/', $u)) $erro = 'Usuário inválido: use de 3 a 40 letras minúsculas, números, ponto, hífen ou sublinhado (sem espaço nem acento).';
            elseif (hash_do_usuario($u, $cfg) !== null) $erro = "O usuário $u já existe.";
            elseif (strlen($senha) < 10) $erro = 'A senha precisa ter pelo menos 10 caracteres.';
            else {
                hv_q('INSERT INTO usuarios (usuario, senha_hash, criado_ts) VALUES (?,?,?)', [$u, password_hash($senha, PASSWORD_DEFAULT), time()]);
                $msg = "Usuário $u criado. Passe para a pessoa o usuário e a senha.";
            }
        } elseif ($acao === 'redefinir_usuario' && $ehPrincipal) {
            $u = (string)($_POST['alvo'] ?? '');
            $senha = (string)($_POST['nova_senha'] ?? '');
            if (strlen($senha) < 10) $erro = 'A senha precisa ter pelo menos 10 caracteres.';
            elseif (hv_q('UPDATE usuarios SET senha_hash=? WHERE usuario=?', [password_hash($senha, PASSWORD_DEFAULT), $u])->rowCount()) $msg = "Senha de $u redefinida.";
        } elseif ($acao === 'remover_usuario' && $ehPrincipal) {
            $u = (string)($_POST['alvo'] ?? '');
            if (hv_q('DELETE FROM usuarios WHERE usuario=?', [$u])->rowCount()) $msg = "Usuário $u removido. Ele perde o acesso imediatamente.";
        }
    }
}

function topo(string $titulo): void
{ ?><!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow"><title><?= h($titulo) ?> · Hidro PR</title>
<link rel="stylesheet" href="painel.css?v=2"></head><body>
<?php }

if (!$logado) {
    topo('Entrar'); ?>
    <main class="login">
      <h1>Monitor de cliques</h1>
      <p class="sub">Hidro PR · acesso restrito</p>
      <?php if ($erro): ?><p class="alerta erro"><?= h($erro) ?></p><?php endif ?>
      <form method="post">
        <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>"><input type="hidden" name="acao" value="entrar">
        <label>Usuário<input name="usuario" autocomplete="username" required autofocus></label>
        <label>Senha<input name="senha" type="password" autocomplete="current-password" required></label>
        <button>Entrar</button>
      </form>
    </main></body></html>
    <?php exit;
}

/* ---------- Painel ---------- */
hv_limpar_antigos();
$dias = in_array((int)($_GET['dias'] ?? 7), [1, 7, 30, 90], true) ? (int)($_GET['dias'] ?? 7) : 7;
$desde = time() - $dias * 86400;
$aba = in_array($_GET['aba'] ?? '', ['ips', 'visitas', 'ajuda', 'conta'], true) ? $_GET['aba'] : 'ips';
$ipDetalhe = filter_var($_GET['ip'] ?? '', FILTER_VALIDATE_IP) ?: '';

// Consulta o provedor (DNS reverso) dos IPs com cliques no anúncio que ainda não foram verificados.
$paraChecar = hv_q("SELECT ip FROM visitas WHERE ts >= ? AND (origem='google_ads' OR robo != '') GROUP BY ip ORDER BY COUNT(*) DESC LIMIT 200", [$desde])->fetchAll(PDO::FETCH_COLUMN);
if ($ipDetalhe) array_unshift($paraChecar, $ipDetalhe);
hv_checar_hosts($paraChecar, 12);

$r = hv_q("SELECT COUNT(*) total, SUM(origem='google_ads') ads, SUM(origem='organico') org, SUM(origem='direto') dir,
            SUM(js=0) semjs, SUM(whatsapp+ligacao+formulario > 0) contatos
           FROM visitas WHERE ts >= ?", [$desde])->fetch();
$ips = hv_analisar_ips($desde);
$suspeitos = array_filter($ips, fn($i) => in_array($i['nivel'], ['alto', 'medio'], true));
$naoChecados = (int)hv_q("SELECT COUNT(DISTINCT v.ip) FROM visitas v LEFT JOIN ip_info i ON i.ip=v.ip WHERE v.ts>=? AND v.origem='google_ads' AND i.ip IS NULL", [$desde])->fetchColumn();
$nomesOrigem = ['google_ads' => 'Google Ads', 'organico' => 'Busca orgânica', 'direto' => 'Direto', 'rede_social' => 'Rede social', 'outro' => 'Outro site', 'interno' => 'Interno'];
$url = fn(array $p) => '?' . http_build_query(array_merge(['dias' => $dias, 'aba' => $aba], $p));

topo('Painel'); ?>
<header class="barra">
  <strong>Hidro PR · Monitor de cliques</strong>
  <nav>
    <?php foreach ([1 => '24 h', 7 => '7 dias', 30 => '30 dias', 90 => '90 dias'] as $d => $rot): ?>
      <a href="<?= h('?' . http_build_query(['dias' => $d, 'aba' => $aba])) ?>" class="<?= $d === $dias ? 'ativo' : '' ?>"><?= $rot ?></a>
    <?php endforeach ?>
  </nav>
  <form method="post"><input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>"><button name="acao" value="sair" class="link">Sair</button></form>
</header>
<main>
<?php if ($msg): ?><p class="alerta ok"><?= h($msg) ?></p><?php endif ?>
<?php if ($erro): ?><p class="alerta erro"><?= h($erro) ?></p><?php endif ?>

<section class="cards">
  <div><span><?= (int)$r['total'] ?></span>visitas</div>
  <div><span><?= (int)$r['ads'] ?></span>cliques do Google Ads</div>
  <div class="ruim"><span><?= count($suspeitos) ?></span>IPs suspeitos</div>
  <div class="ruim"><span><?= (int)$r['semjs'] ?></span>visitas sem carregar a página (prováveis robôs)</div>
  <div class="bom"><span><?= (int)$r['contatos'] ?></span>visitas que clicaram em WhatsApp/ligar</div>
</section>

<nav class="abas">
  <a href="<?= h($url(['aba' => 'ips', 'ip' => null])) ?>" class="<?= $aba === 'ips' && !$ipDetalhe ? 'ativo' : '' ?>">IPs suspeitos</a>
  <a href="<?= h($url(['aba' => 'visitas', 'ip' => null])) ?>" class="<?= $aba === 'visitas' ? 'ativo' : '' ?>">Todas as visitas</a>
  <a href="<?= h($url(['aba' => 'ajuda', 'ip' => null])) ?>" class="<?= $aba === 'ajuda' ? 'ativo' : '' ?>">Como usar</a>
  <a href="<?= h($url(['aba' => 'conta', 'ip' => null])) ?>" class="<?= $aba === 'conta' ? 'ativo' : '' ?>">Usuários e senha</a>
</nav>

<?php if ($ipDetalhe):
    $info = null;
    foreach ($ips as $i) if ($i['ip'] === $ipDetalhe) $info = $i;
    $vs = hv_q('SELECT * FROM visitas WHERE ip=? ORDER BY ts DESC LIMIT 300', [$ipDetalhe])->fetchAll(); ?>
  <h2>IP <?= h($ipDetalhe) ?></h2>
  <p>Provedor (DNS reverso): <strong><?= h($info['host'] ?? '') ?: 'sem nome' ?></strong>
    <?php if ($info): ?> · Suspeita: <span class="nivel <?= h($info['nivel']) ?>"><?= h($info['nivel']) ?></span> (<?= h(implode('; ', $info['motivos'])) ?>)<?php endif ?></p>
  <?php if ($info && $info['compartilhado']): ?><p class="alerta aviso">⚠ Este IP parece ser compartilhado (operadora de celular ou internet com CGNAT). Bloquear pode impedir que clientes reais vejam o anúncio.</p><?php endif ?>
  <?php $lista = $vs; include __DIR__ . '/tabela-visitas.php'; ?>

<?php elseif ($aba === 'ips'): ?>
  <p class="dica">Marcados automaticamente: IPs de suspeita <b>alta</b> que ainda não foram excluídos e não parecem compartilhados. Revise, clique em <b>Copiar lista</b> e cole em Google Ads › Campanha › Configurações › Exclusões de IP (até 500 por campanha). Depois clique em <b>Marcar como excluídos</b> para eles não aparecerem de novo na próxima lista.</p>
  <?php if ($naoChecados > 0): ?><p class="dica">Ainda falta verificar o provedor de <?= $naoChecados ?> IP(s). Recarregue a página para verificar mais 12.</p><?php endif ?>
  <form method="post" id="form-ips">
    <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
    <div class="acoes">
      <button type="button" id="copiar">📋 Copiar lista para o Google Ads</button>
      <label class="check"><input type="checkbox" id="agrupar"> Agrupar faixas (ex.: 201.10.20.*) quando houver 3+ IPs suspeitos da mesma faixa</label>
      <button name="acao" value="marcar" class="sec">Marcar como excluídos</button>
      <button name="acao" value="desmarcar" class="sec">Desmarcar</button>
      <span id="contagem"></span>
    </div>
    <textarea id="saida" readonly hidden></textarea>
    <div class="rolagem"><table>
      <thead><tr><th><input type="checkbox" id="todos" title="Marcar todos"></th><th>IP</th><th>Suspeita</th><th>Cliques Ads</th><th>Visitas</th><th>Tempo médio</th><th>Dispositivo</th><th>Provedor</th><th>Motivos</th><th>Última</th></tr></thead>
      <tbody>
      <?php foreach ($ips as $i):
          if ($i['nivel'] === 'baixo' && (int)$i['cliques_ads'] < 1) continue;
          $auto = $i['nivel'] === 'alto' && !$i['excluido'] && !$i['compartilhado']; ?>
        <tr class="<?= $i['excluido'] ? 'excluido' : '' ?>">
          <td><input type="checkbox" name="ips[]" value="<?= h($i['ip']) ?>" <?= $i['compartilhado'] ? 'data-compartilhado="1"' : '' ?> <?= $auto ? 'checked' : '' ?>></td>
          <td><a href="<?= h($url(['ip' => $i['ip']])) ?>"><?= h($i['ip']) ?></a>
            <?php if ($i['excluido']): ?><small class="tag">já excluído</small><?php endif ?>
            <?php if ($i['compartilhado']): ?><small class="tag aviso" title="Pode ser operadora de celular/CGNAT: bloquear pode barrar clientes reais">⚠ IP compartilhado</small><?php endif ?></td>
          <td><span class="nivel <?= h($i['nivel']) ?>"><?= $i['nivel'] === 'google' ? 'robô do Google (normal)' : h($i['nivel']) ?></span></td>
          <td><?= (int)$i['cliques_ads'] ?></td>
          <td><?= (int)$i['visitas'] ?></td>
          <td><?= $i['media_ms'] !== null ? number_format((float)$i['media_ms'] / 1000, 1, ',', '') . ' s' : '—' ?></td>
          <td><?= h($i['dispositivos']) ?></td>
          <td class="peq"><?= $i['host'] === null ? '<i>verificando…</i>' : (h($i['host']) ?: '<i>sem nome</i>') ?><?= $i['datacenter'] ? ' <small class="tag ruim">datacenter</small>' : '' ?></td>
          <td class="peq"><?= h(implode('; ', $i['motivos'])) ?></td>
          <td class="peq"><?= hv_data((int)$i['ultima']) ?></td>
        </tr>
      <?php endforeach ?>
      </tbody>
    </table></div>
  </form>

<?php elseif ($aba === 'visitas'):
    $origem = array_key_exists($_GET['origem'] ?? '', $nomesOrigem) ? $_GET['origem'] : '';
    $lista = $origem
        ? hv_q('SELECT * FROM visitas WHERE ts >= ? AND origem=? ORDER BY ts DESC LIMIT 500', [$desde, $origem])->fetchAll()
        : hv_q('SELECT * FROM visitas WHERE ts >= ? ORDER BY ts DESC LIMIT 500', [$desde])->fetchAll(); ?>
  <p class="filtros">Origem:
    <a href="<?= h($url(['origem' => null])) ?>" class="<?= $origem === '' ? 'ativo' : '' ?>">todas</a>
    <?php foreach ($nomesOrigem as $k => $n): ?><a href="<?= h($url(['origem' => $k])) ?>" class="<?= $origem === $k ? 'ativo' : '' ?>"><?= h($n) ?></a><?php endforeach ?>
  </p>
  <p class="dica">Mostrando as 500 mais recentes do período.</p>
  <?php include __DIR__ . '/tabela-visitas.php'; ?>

<?php elseif ($aba === 'ajuda'): ?>
  <section class="texto">
    <h2>Como ler o painel</h2>
    <ul>
      <li><b>Sem JavaScript</b>: o endereço pediu a página, mas ela não abriu num navegador de verdade. Quase sempre é robô.</li>
      <li><b>Saiu em menos de 2 s</b> e <b>nenhuma interação</b>: a pessoa (ou robô) não rolou, não tocou e não clicou em nada.</li>
      <li><b>Datacenter</b>: o IP pertence a servidor (Amazon, Google Cloud, OVH…). Pessoas comuns não navegam de servidores.</li>
      <li><b>Robô do Google (normal)</b>: o Google visita a página do anúncio para verificá-la. Nunca bloqueie esses IPs.</li>
      <li><b>⚠ IP compartilhado</b>: operadoras de celular e muitos provedores colocam centenas de clientes atrás do mesmo IP (CGNAT). Bloquear esse IP pode esconder o anúncio de clientes reais. Bloqueie só se a suspeita for muito clara.</li>
      <li>IPs que clicaram em <b>WhatsApp ou Ligar</b> perdem pontos de suspeita, pois provavelmente são clientes.</li>
    </ul>
    <h2>Colar no Google Ads</h2>
    <ol>
      <li>Clique em <b>Copiar lista</b> na aba IPs suspeitos.</li>
      <li>No Google Ads: Campanhas › escolha a campanha › <b>Configurações</b> › <b>Configurações adicionais</b> › <b>Exclusões de IP</b>.</li>
      <li>Cole a lista (um IP por linha) e salve. O limite é de 500 IPs por campanha.</li>
      <li>Volte ao painel e clique em <b>Marcar como excluídos</b>.</li>
    </ol>
    <h2>Recomendado: sufixo do URL final</h2>
    <p>Para o painel mostrar campanha, palavra-chave e rede de cada clique, cole isto no campo <b>Sufixo do URL final</b> do Google Ads (em Administrador › Configurações da conta › Acompanhamento, para valer na conta toda, ou nas Configurações da campanha › Opções de URL da campanha):</p>
    <pre>cmp={campaignid}&amp;kw={keyword}&amp;net={network}</pre>
    <p class="dica">Na coluna Rede: g = Pesquisa Google, s = parceiros de pesquisa, d = Display. Se muitos suspeitos vierem de "s", desative os parceiros de pesquisa na campanha.</p>
    <p class="dica">As visitas são apagadas automaticamente após <?= HV_RETENCAO_DIAS ?> dias.</p>
  </section>

<?php else: ?>
  <section class="texto">
    <h2>Trocar minha senha</h2>
    <p class="dica">Você entrou como <b><?= h($eu) ?></b>.</p>
    <form method="post" class="estreito">
      <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>"><input type="hidden" name="acao" value="senha">
      <label>Senha atual<input type="password" name="atual" required autocomplete="current-password"></label>
      <label>Nova senha (mínimo 10 caracteres)<input type="password" name="nova" minlength="10" required autocomplete="new-password"></label>
      <button>Salvar</button>
    </form>

    <h2>Usuários</h2>
    <?php if (!$ehPrincipal): ?>
      <p class="dica">Só o usuário principal (<b><?= h($principal) ?></b>) pode criar ou remover usuários.</p>
    <?php else:
      $usuarios = hv_q('SELECT usuario, criado_ts FROM usuarios ORDER BY usuario')->fetchAll(); ?>
      <p class="dica">Todos os usuários veem o painel inteiro. Só você (<b><?= h($principal) ?></b>, usuário principal) pode criar, redefinir senha e remover usuários.</p>
      <div class="rolagem"><table>
        <thead><tr><th>Usuário</th><th>Criado em</th><th>Redefinir senha</th><th></th></tr></thead>
        <tbody>
          <tr><td><b><?= h($principal) ?></b> <small class="tag">principal</small></td><td>—</td><td class="peq">use "Trocar minha senha" acima</td><td></td></tr>
          <?php foreach ($usuarios as $us): ?>
          <tr>
            <td><?= h($us['usuario']) ?></td>
            <td class="peq"><?= hv_data((int)$us['criado_ts']) ?></td>
            <td>
              <form method="post" class="linha">
                <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>"><input type="hidden" name="acao" value="redefinir_usuario"><input type="hidden" name="alvo" value="<?= h($us['usuario']) ?>">
                <input type="password" name="nova_senha" minlength="10" required placeholder="nova senha" autocomplete="new-password"><button class="sec">Redefinir</button>
              </form>
            </td>
            <td>
              <form method="post" onsubmit="return confirm('Remover o usuário <?= h($us['usuario']) ?>?')">
                <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>"><input type="hidden" name="acao" value="remover_usuario"><input type="hidden" name="alvo" value="<?= h($us['usuario']) ?>">
                <button class="perigo">Remover</button>
              </form>
            </td>
          </tr>
          <?php endforeach ?>
        </tbody>
      </table></div>

      <h3>Criar usuário</h3>
      <form method="post" class="estreito">
        <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>"><input type="hidden" name="acao" value="criar_usuario">
        <label>Usuário (sem espaço nem acento, ex.: joao)<input name="novo_usuario" required pattern="[a-zA-Z0-9._\-]{3,40}" autocomplete="off"></label>
        <label>Senha (mínimo 10 caracteres)<input type="password" name="nova_senha" minlength="10" required autocomplete="new-password"></label>
        <button>Criar usuário</button>
      </form>
    <?php endif ?>
  </section>
<?php endif ?>
</main>
<script src="painel.js?v=1"></script>
</body></html>
