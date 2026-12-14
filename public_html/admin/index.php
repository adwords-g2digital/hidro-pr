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
/* ---------- Usuários ----------
 * Todos os usuários ficam na tabela "usuarios" (a sessão guarda o número interno, então trocar o nome não desconecta).
 * Na primeira execução, o usuário de config.php é copiado para lá como Admin. Funções: admin | visualizador.
 */
hv_q('CREATE TABLE IF NOT EXISTS usuarios (usuario TEXT PRIMARY KEY, senha_hash TEXT NOT NULL, criado_ts INTEGER NOT NULL)');
$colunas = array_column(hv_q('PRAGMA table_info(usuarios)')->fetchAll(), 'name');
if (!in_array('funcao', $colunas, true)) hv_q("ALTER TABLE usuarios ADD COLUMN funcao TEXT NOT NULL DEFAULT 'admin'");
if (!hv_q("SELECT 1 FROM ajustes WHERE chave='principal_migrado'")->fetchColumn()) {
    $hashPrincipal = hv_q("SELECT valor FROM ajustes WHERE chave='senha_hash'")->fetchColumn() ?: $cfg['senha_hash'];
    hv_q("INSERT OR IGNORE INTO usuarios (usuario, senha_hash, criado_ts, funcao) VALUES (?,?,?,'admin')", [$cfg['usuario'], $hashPrincipal, time()]);
    hv_q("INSERT OR REPLACE INTO ajustes (chave, valor) VALUES ('principal_migrado', '1')");
}
const FUNCOES = ['admin' => 'Admin', 'visualizador' => 'Visualizador'];

function usuario_por_id(int $id): ?array
{
    $u = hv_q('SELECT rowid AS id, usuario, senha_hash, funcao, criado_ts FROM usuarios WHERE rowid=?', [$id])->fetch();
    return $u ?: null;
}
function qtd_admins(): int
{
    return (int)hv_q("SELECT COUNT(*) FROM usuarios WHERE funcao='admin'")->fetchColumn();
}
function nome_valido(string $u): bool
{
    return (bool)preg_match('/^[a-z0-9._-]{3,40}$/', $u);
}
const ERRO_NOME = 'Nome de usuário inválido: use de 3 a 40 letras minúsculas, números, ponto, hífen ou sublinhado (sem espaço nem acento).';

// Sessões abertas antes desta versão guardavam o nome; converte para o número interno.
if (!empty($_SESSION['ok']) && empty($_SESSION['uid'])) {
    $_SESSION['uid'] = (int)hv_q('SELECT rowid FROM usuarios WHERE usuario=?', [(string)($_SESSION['usuario'] ?? $cfg['usuario'])])->fetchColumn();
}
$eu = !empty($_SESSION['ok']) && ($_SESSION['ua'] ?? '') === ($_SERVER['HTTP_USER_AGENT'] ?? '')
    ? usuario_por_id((int)($_SESSION['uid'] ?? 0)) : null; // usuário removido perde o acesso na hora
$logado = $eu !== null;
$ehAdmin = $logado && $eu['funcao'] === 'admin';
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
        $u = hv_q('SELECT rowid AS id, senha_hash FROM usuarios WHERE usuario=?', [strtolower(trim((string)($_POST['usuario'] ?? '')))])->fetch();
        if ($falhas >= 8) {
            $erro = 'Muitas tentativas. Aguarde 15 minutos.';
        } elseif ($u && password_verify((string)($_POST['senha'] ?? ''), $u['senha_hash'])) {
            session_regenerate_id(true);
            $_SESSION['ok'] = 1;
            $_SESSION['uid'] = (int)$u['id'];
            $_SESSION['ua'] = $_SERVER['HTTP_USER_AGENT'] ?? '';
            hv_q('DELETE FROM tentativas WHERE ip=?', [$ip]);
            header('Location: ./');
            exit;
        } else {
            hv_q('INSERT INTO tentativas (ip, ts) VALUES (?,?)', [$ip, time()]);
            usleep(600000);
            $erro = 'Usuário ou senha incorretos.';
        }
    } elseif ($acao === 'sair') {
        $_SESSION = [];
        session_destroy();
        header('Location: ./');
        exit;
    } elseif ($ehAdmin) {
        $ips = array_values(array_filter(array_map('trim', (array)($_POST['ips'] ?? [])), fn($i) => (bool)filter_var($i, FILTER_VALIDATE_IP)));
        $alvo = usuario_por_id((int)($_POST['alvo'] ?? 0));
        $novoNome = strtolower(trim((string)($_POST['novo_usuario'] ?? '')));
        $novaSenha = (string)($_POST['nova_senha'] ?? '');
        $novaFuncao = (string)($_POST['funcao'] ?? '');
        $nomeEmUso = fn(string $n, int $exceto = 0) => (bool)hv_q('SELECT 1 FROM usuarios WHERE usuario=? AND rowid != ?', [$n, $exceto])->fetchColumn();

        if ($acao === 'marcar' && $ips) {
            foreach ($ips as $i) hv_q('INSERT OR IGNORE INTO excluidos (ip, ts) VALUES (?,?)', [$i, time()]);
            $msg = count($ips) . ' IP(s) marcados como já excluídos no Google Ads.';
        } elseif ($acao === 'desmarcar' && $ips) {
            foreach ($ips as $i) hv_q('DELETE FROM excluidos WHERE ip=?', [$i]);
            $msg = count($ips) . ' IP(s) desmarcados.';
        } elseif ($acao === 'senha') {
            if (!password_verify((string)($_POST['atual'] ?? ''), $eu['senha_hash'])) $erro = 'Senha atual incorreta.';
            elseif (strlen((string)($_POST['nova'] ?? '')) < 10) $erro = 'A nova senha precisa ter pelo menos 10 caracteres.';
            else {
                hv_q('UPDATE usuarios SET senha_hash=? WHERE rowid=?', [password_hash((string)$_POST['nova'], PASSWORD_DEFAULT), $eu['id']]);
                $msg = 'Senha alterada.';
            }
        } elseif ($acao === 'criar_usuario') {
            if (!nome_valido($novoNome)) $erro = ERRO_NOME;
            elseif ($nomeEmUso($novoNome)) $erro = "O usuário $novoNome já existe.";
            elseif (strlen($novaSenha) < 10) $erro = 'A senha precisa ter pelo menos 10 caracteres.';
            elseif (!isset(FUNCOES[$novaFuncao])) $erro = 'Escolha a função do usuário.';
            else {
                hv_q('INSERT INTO usuarios (usuario, senha_hash, criado_ts, funcao) VALUES (?,?,?,?)', [$novoNome, password_hash($novaSenha, PASSWORD_DEFAULT), time(), $novaFuncao]);
                $msg = "Usuário $novoNome criado como " . FUNCOES[$novaFuncao] . '. Passe para a pessoa o usuário e a senha.';
            }
        } elseif ($acao === 'editar_usuario' && $alvo) {
            if (!nome_valido($novoNome)) $erro = ERRO_NOME;
            elseif ($nomeEmUso($novoNome, (int)$alvo['id'])) $erro = "Já existe outro usuário chamado $novoNome.";
            elseif (!isset(FUNCOES[$novaFuncao])) $erro = 'Função inválida.';
            elseif ($alvo['funcao'] === 'admin' && $novaFuncao !== 'admin' && qtd_admins() <= 1) $erro = 'É preciso ter pelo menos um Admin. Crie outro Admin antes de mudar este.';
            elseif ($novaSenha !== '' && strlen($novaSenha) < 10) $erro = 'A nova senha precisa ter pelo menos 10 caracteres.';
            else {
                hv_q('UPDATE usuarios SET usuario=?, funcao=? WHERE rowid=?', [$novoNome, $novaFuncao, $alvo['id']]);
                if ($novaSenha !== '') hv_q('UPDATE usuarios SET senha_hash=? WHERE rowid=?', [password_hash($novaSenha, PASSWORD_DEFAULT), $alvo['id']]);
                $msg = "Usuário $novoNome salvo." . ($novaSenha !== '' ? ' Senha redefinida.' : '');
                $eu = usuario_por_id((int)$eu['id']);
                $ehAdmin = $eu['funcao'] === 'admin';
            }
        } elseif ($acao === 'remover_usuario' && $alvo) {
            if ((int)$alvo['id'] === (int)$eu['id']) $erro = 'Você não pode remover o próprio usuário.';
            elseif ($alvo['funcao'] === 'admin' && qtd_admins() <= 1) $erro = 'É preciso ter pelo menos um Admin.';
            else {
                hv_q('DELETE FROM usuarios WHERE rowid=?', [$alvo['id']]);
                $msg = "Usuário {$alvo['usuario']} removido. Ele perde o acesso imediatamente.";
            }
        }
    }
}

function topo(string $titulo): void
{ ?><!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow"><title><?= h($titulo) ?> · Hidro PR</title>
<link rel="stylesheet" href="painel.css?v=5"></head><body>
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
$abasPermitidas = $ehAdmin ? ['ips', 'visitas', 'ajuda', 'conta'] : ['ips', 'visitas'];
$aba = in_array($_GET['aba'] ?? '', $abasPermitidas, true) ? $_GET['aba'] : 'ips';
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
  <span class="quem"><?= h($eu['usuario']) ?> · <?= h(FUNCOES[$eu['funcao']] ?? '') ?></span>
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
  <?php if ($ehAdmin): ?>
  <a href="<?= h($url(['aba' => 'ajuda', 'ip' => null])) ?>" class="<?= $aba === 'ajuda' ? 'ativo' : '' ?>">Como usar</a>
  <a href="<?= h($url(['aba' => 'conta', 'ip' => null])) ?>" class="<?= $aba === 'conta' ? 'ativo' : '' ?>">Usuários e senha</a>
  <?php endif ?>
  <?php if (in_array($aba, ['ips', 'visitas'], true) || $ipDetalhe): ?>
  <a href="?<?= h((string)($_SERVER['QUERY_STRING'] ?? '')) ?>" class="atualizar" title="Recarregar visitas e IPs mantendo a aba e os filtros">🔄 Atualizar</a>
  <span class="atualizado">atualizado às <?= (new DateTime('now', new DateTimeZone(HV_TZ)))->format('H:i') ?></span>
  <?php endif ?>
</nav>

<?php if ($ipDetalhe):
    $info = null;
    foreach ($ips as $i) if ($i['ip'] === $ipDetalhe) $info = $i;
    $vs = hv_q('SELECT * FROM visitas WHERE ip=? ORDER BY ts DESC LIMIT 300', [$ipDetalhe])->fetchAll(); ?>
  <h2>IP <?= h($ipDetalhe) ?></h2>
  <p>Localização aproximada: <strong><?= h(hv_geo($ipDetalhe)) ?: 'desconhecida' ?></strong> · Provedor (DNS reverso): <strong><?= h($info['host'] ?? '') ?: 'sem nome' ?></strong>
    <?php if ($info): ?> · Suspeita: <span class="nivel <?= h($info['nivel']) ?>"><?= h($info['nivel']) ?></span> (<?= h(implode('; ', $info['motivos'])) ?>)<?php endif ?></p>
  <?php if ($info && $info['compartilhado']): ?><p class="alerta aviso">⚠ Este IP parece ser compartilhado (operadora de celular ou internet com CGNAT). Bloquear pode impedir que clientes reais vejam o anúncio.</p><?php endif ?>
  <?php $lista = $vs; include __DIR__ . '/tabela-visitas.php'; ?>

<?php elseif ($aba === 'ips'): ?>
  <p class="dica">Marcados automaticamente: IPs de suspeita <b>alta</b> que ainda não foram excluídos e não parecem compartilhados. Revise, clique em <b>Copiar lista</b> e cole em Google Ads › Campanha › Configurações › Exclusões de IP (até 500 por campanha).<?php if ($ehAdmin): ?> Depois clique em <b>Marcar como excluídos</b> para eles não aparecerem de novo na próxima lista.<?php endif ?></p>
  <?php if ($naoChecados > 0): ?><p class="dica">Ainda falta verificar o provedor de <?= $naoChecados ?> IP(s). Recarregue a página para verificar mais 12.</p><?php endif ?>
  <form method="post" id="form-ips">
    <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
    <div class="acoes">
      <button type="button" id="copiar">📋 Copiar lista para o Google Ads</button>
      <label class="check"><input type="checkbox" id="agrupar"> Agrupar faixas (ex.: 201.10.20.*) quando houver 3+ IPs suspeitos da mesma faixa</label>
      <?php if ($ehAdmin): ?>
      <button name="acao" value="marcar" class="sec">Marcar como excluídos</button>
      <button name="acao" value="desmarcar" class="sec">Desmarcar</button>
      <?php endif ?>
      <span id="contagem"></span>
    </div>
    <textarea id="saida" readonly hidden></textarea>
    <div class="rolagem"><table>
      <thead><tr><th><input type="checkbox" id="todos" title="Marcar todos"></th><th>IP</th><th>Localização</th><th>Suspeita</th><th>Cliques Ads</th><th>Visitas</th><th>Tempo médio</th><th>Dispositivo</th><th>Provedor</th><th>Motivos</th><th>Última</th></tr></thead>
      <tbody>
      <?php foreach ($ips as $i):
          if ($i['nivel'] === 'baixo' && (int)$i['cliques_ads'] < 1) continue;
          $auto = $i['nivel'] === 'alto' && !$i['excluido'] && !$i['compartilhado']; ?>
        <tr class="<?= $i['excluido'] ? 'excluido' : '' ?>">
          <td><input type="checkbox" name="ips[]" value="<?= h($i['ip']) ?>" <?= $i['compartilhado'] ? 'data-compartilhado="1"' : '' ?> <?= $auto ? 'checked' : '' ?>></td>
          <td><a href="<?= h($url(['ip' => $i['ip']])) ?>"><?= h($i['ip']) ?></a>
            <?php if ($i['excluido']): ?><small class="tag">já excluído</small><?php endif ?>
            <?php if ($i['compartilhado']): ?><small class="tag aviso" title="Pode ser operadora de celular/CGNAT: bloquear pode barrar clientes reais">⚠ IP compartilhado</small><?php endif ?></td>
          <td class="peq"><?= h(hv_geo($i['ip'])) ?: '—' ?></td>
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

<?php else:
    $usuarios = hv_q('SELECT rowid AS id, usuario, funcao, criado_ts FROM usuarios ORDER BY funcao, usuario')->fetchAll(); ?>
  <section class="texto largo">
    <h2>Trocar minha senha</h2>
    <p class="dica">Você entrou como <b><?= h($eu['usuario']) ?></b>.</p>
    <form method="post" class="estreito">
      <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>"><input type="hidden" name="acao" value="senha">
      <label>Senha atual<input type="password" name="atual" required autocomplete="current-password"></label>
      <label>Nova senha (mínimo 10 caracteres)<input type="password" name="nova" minlength="10" required autocomplete="new-password"></label>
      <button>Salvar</button>
    </form>

    <h2>Usuários</h2>
    <p class="dica"><b>Admin</b>: vê todas as abas, marca IPs como excluídos e gerencia usuários. <b>Visualizador</b>: vê só as abas IPs suspeitos e Todas as visitas, e pode copiar a lista de IPs.</p>
    <div class="rolagem"><table>
      <thead><tr><th>Nome de usuário</th><th>Função</th><th>Nova senha (opcional)</th><th></th><th>Criado em</th><th></th></tr></thead>
      <tbody>
      <?php foreach ($usuarios as $us): $f = 'u' . (int)$us['id']; ?>
        <tr>
          <td><input form="<?= $f ?>" name="novo_usuario" value="<?= h($us['usuario']) ?>" required pattern="[a-zA-Z0-9._\-]{3,40}" class="campo"><?= (int)$us['id'] === (int)$eu['id'] ? ' <small class="tag">você</small>' : '' ?></td>
          <td><select form="<?= $f ?>" name="funcao" class="campo"><?php foreach (FUNCOES as $k => $n): ?><option value="<?= $k ?>" <?= $us['funcao'] === $k ? 'selected' : '' ?>><?= $n ?></option><?php endforeach ?></select></td>
          <td><input form="<?= $f ?>" type="password" name="nova_senha" minlength="10" placeholder="deixe vazio para manter" autocomplete="new-password" class="campo"></td>
          <td><form method="post" id="<?= $f ?>"><input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>"><input type="hidden" name="acao" value="editar_usuario"><input type="hidden" name="alvo" value="<?= (int)$us['id'] ?>"><button class="sec">Salvar</button></form></td>
          <td class="peq"><?= hv_data((int)$us['criado_ts']) ?></td>
          <td><?php if ((int)$us['id'] !== (int)$eu['id']): ?>
            <form method="post" onsubmit="return confirm('Remover o usuário <?= h($us['usuario']) ?>?')"><input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>"><input type="hidden" name="acao" value="remover_usuario"><input type="hidden" name="alvo" value="<?= (int)$us['id'] ?>"><button class="perigo">Remover</button></form>
          <?php endif ?></td>
        </tr>
      <?php endforeach ?>
      </tbody>
    </table></div>
    <p class="dica">Para mudar o nome, a função ou a senha de alguém, altere na linha e clique em <b>Salvar</b>. Quem está usando o painel continua conectado.</p>

    <h3>Criar usuário</h3>
    <form method="post" class="estreito">
      <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>"><input type="hidden" name="acao" value="criar_usuario">
      <label>Nome de usuário (sem espaço nem acento, ex.: joao)<input name="novo_usuario" required pattern="[a-zA-Z0-9._\-]{3,40}" autocomplete="off"></label>
      <label>Senha (mínimo 10 caracteres)<input type="password" name="nova_senha" minlength="10" required autocomplete="new-password"></label>
      <label>Função<select name="funcao"><option value="visualizador">Visualizador</option><option value="admin">Admin</option></select></label>
      <button>Criar usuário</button>
    </form>
  </section>
<?php endif ?>
<p class="rodape"><?php if (!hv_geo_disponivel()): ?>A localização dos IPs aparece depois que a base de localização for instalada pela publicação automática. <?php endif ?><a href="https://db-ip.com" rel="noopener" target="_blank">IP Geolocation by DB-IP</a> · a localização é aproximada (em celular costuma mostrar a cidade da central da operadora).</p>
</main>
<script src="painel.js?v=1"></script>
</body></html>
