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
    hv_migrar();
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
        } elseif ($acao === 'auto_token') {
            hv_salvar_ajuste('auto_token', bin2hex(random_bytes(24)));
            $msg = 'Novo código gerado. Copie o script de novo e substitua o antigo no Google Ads (o antigo deixa de funcionar).';
        } elseif ($acao === 'auto_salvar') {
            hv_salvar_ajuste('auto_ativo', !empty($_POST['ativo']) ? '1' : '0');
            hv_salvar_ajuste('auto_limiar_compartilhado', (string)max(5, min(500, (int)($_POST['limiar'] ?? 20))));
            $msg = 'Configuração da exclusão automática salva.';
        } elseif ($acao === 'salvar_area') {
            $texto = trim(str_replace("\r", '', mb_substr((string)($_POST['cidades'] ?? ''), 0, 5000)));
            hv_q("INSERT OR REPLACE INTO ajustes (chave, valor) VALUES ('area_cidades', ?)", [$texto]);
            $msg = 'Área atendida salva.';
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
<link rel="stylesheet" href="painel.css?v=11"></head><body>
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
$abasPermitidas = $ehAdmin ? ['ips', 'excluidos', 'visitas', 'campanhas', 'area', 'auto', 'ajuda', 'conta'] : ['ips', 'excluidos', 'visitas', 'campanhas'];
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
$susp = hv_ips_suspeitos($ips);
$origensExcl = hv_q('SELECT ip, origem FROM excluidos')->fetchAll(PDO::FETCH_KEY_PAIR);
$porDia = hv_cliques_por_dia(30, $dias === 30 ? $susp : hv_ips_suspeitos(hv_analisar_ips(time() - 30 * 86400)));
$hojeDados = end($porDia);
$res = ['ads' => 0, 'susp' => 0, 'conv' => 0, 'fora' => 0];
foreach (hv_q("SELECT ip, (whatsapp+ligacao+formulario > 0) conv FROM visitas WHERE origem='google_ads' AND ts >= ?", [$desde]) as $v) {
    $res['ads']++;
    if (isset($susp[$v['ip']])) $res['susp']++;
    if ($v['conv']) $res['conv']++;
    if (hv_fora_area($v['ip'])) $res['fora']++;
}
$pct = fn(int $a, int $b) => $b > 0 ? number_format(100 * $a / $b, 0, ',', '') . '%' : '—';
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

<?php if (in_array($aba, ['ips', 'excluidos', 'visitas', 'campanhas'], true) && !$ipDetalhe): ?>
<section class="cards">
  <div><span><?= (int)$hojeDados[0] ?></span>cliques do anúncio hoje</div>
  <div class="ruim"><span><?= (int)$hojeDados[1] ?> <small><?= $pct((int)$hojeDados[1], (int)$hojeDados[0]) ?></small></span>suspeitos hoje</div>
  <div><span><?= $res['ads'] ?></span>cliques do anúncio no período</div>
  <div class="ruim"><span><?= $res['susp'] ?> <small><?= $pct($res['susp'], $res['ads']) ?></small></span>cliques suspeitos no período</div>
  <div class="bom"><span><?= $res['conv'] ?> <small><?= $pct($res['conv'], $res['ads']) ?></small></span>conversões do anúncio (WhatsApp, ligação ou formulário)</div>
  <div class="ruim"><span><?= $res['fora'] ?> <small><?= $pct($res['fora'], $res['ads']) ?></small></span>cliques de fora da área atendida<?= hv_geo_disponivel() ? '' : ' (aguardando base de localização)' ?></div>
</section>
<?php include __DIR__ . '/grafico.php'; ?>
<?php endif ?>

<nav class="abas">
  <a href="<?= h($url(['aba' => 'ips', 'ip' => null])) ?>" class="<?= $aba === 'ips' && !$ipDetalhe ? 'ativo' : '' ?>">IPs suspeitos</a>
  <a href="<?= h($url(['aba' => 'excluidos', 'ip' => null, 'pag' => null])) ?>" class="<?= $aba === 'excluidos' ? 'ativo' : '' ?>">Já excluídos no Google Ads</a>
  <a href="<?= h($url(['aba' => 'visitas', 'ip' => null])) ?>" class="<?= $aba === 'visitas' ? 'ativo' : '' ?>">Todas as visitas</a>
  <a href="<?= h($url(['aba' => 'campanhas', 'ip' => null])) ?>" class="<?= $aba === 'campanhas' ? 'ativo' : '' ?>">Campanhas e palavras</a>
  <?php if ($ehAdmin): ?>
  <a href="<?= h($url(['aba' => 'area', 'ip' => null])) ?>" class="<?= $aba === 'area' ? 'ativo' : '' ?>">Área atendida</a>
  <a href="<?= h($url(['aba' => 'auto', 'ip' => null])) ?>" class="<?= $aba === 'auto' ? 'ativo' : '' ?>">Exclusão automática</a>
  <a href="<?= h($url(['aba' => 'ajuda', 'ip' => null])) ?>" class="<?= $aba === 'ajuda' ? 'ativo' : '' ?>">Como usar</a>
  <a href="<?= h($url(['aba' => 'conta', 'ip' => null])) ?>" class="<?= $aba === 'conta' ? 'ativo' : '' ?>">Usuários e senha</a>
  <?php endif ?>
  <?php if (in_array($aba, ['ips', 'excluidos', 'visitas', 'campanhas'], true) || $ipDetalhe): ?>
  <a href="?<?= h((string)($_SERVER['QUERY_STRING'] ?? '')) ?>" class="atualizar" title="Recarregar visitas e IPs mantendo a aba e os filtros">🔄 Atualizar</a>
  <span class="atualizado">atualizado às <?= (new DateTime('now', new DateTimeZone(HV_TZ)))->format('H:i') ?></span>
  <?php endif ?>
</nav>

<?php if ($ipDetalhe):
    $info = null;
    foreach ($ips as $i) if ($i['ip'] === $ipDetalhe) $info = $i;
    $vs = hv_q('SELECT * FROM visitas WHERE ip=? ORDER BY ts DESC LIMIT 300', [$ipDetalhe])->fetchAll(); ?>
  <h2>IP <?= h($ipDetalhe) ?></h2>
  <p>Localização aproximada: <strong><?= h(hv_geo($ipDetalhe)) ?: 'desconhecida' ?></strong> · Dono do IP: <strong><?= h(hv_asn($ipDetalhe)['org']) ?: 'desconhecido' ?><?= hv_asn($ipDetalhe)['num'] ? ' (AS' . hv_asn($ipDetalhe)['num'] . ')' : '' ?></strong> · Provedor (DNS reverso): <strong><?= h($info['host'] ?? '') ?: 'sem nome' ?></strong>
    <?php if ($info): ?> · Suspeita: <span class="nivel <?= h($info['nivel']) ?>"><?= h($info['nivel']) ?></span> (<?= h(implode('; ', $info['motivos'])) ?>)<?php endif ?></p>
  <?php if ($info && $info['compartilhado']): ?><p class="alerta aviso">⚠ Este IP parece ser compartilhado (operadora de celular ou internet com CGNAT). Bloquear pode impedir que clientes reais vejam o anúncio.</p><?php endif ?>
  <?php $lista = $vs; include __DIR__ . '/tabela-visitas.php'; ?>

<?php elseif ($aba === 'ips' || $aba === 'excluidos'): ?>
  <?php if ($aba === 'excluidos'): ?>
  <p class="dica">IPs já excluídos nas campanhas do Google Ads (marcados por você ou pelo script automático), 10 por página. Para um IP voltar à lista de suspeitos, marque e clique em <b>Desmarcar</b>.</p>
  <?php else: ?>
  <p class="dica">Marcados automaticamente: IPs de suspeita <b>alta</b> que ainda não foram excluídos e não parecem compartilhados. Revise, clique em <b>Copiar lista</b> e cole em Google Ads › Campanha › Configurações › Exclusões de IP (até 500 por campanha).<?php if ($ehAdmin): ?> Depois clique em <b>Marcar como excluídos</b> para eles irem para a aba Já excluídos.<?php endif ?></p>
  <?php endif ?>
  <?php if ($naoChecados > 0): ?><p class="dica">Ainda falta verificar o provedor de <?= $naoChecados ?> IP(s). Recarregue a página para verificar mais 12.</p><?php endif ?>
  <form method="post" id="form-ips">
    <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
    <div class="acoes">
      <button type="button" id="copiar">📋 Copiar lista para o Google Ads</button>
      <label class="check"><input type="checkbox" id="agrupar"> Agrupar faixas (ex.: 201.10.20.*) quando houver 3+ IPs suspeitos da mesma faixa</label>
      <?php if ($ehAdmin): ?>
      <?php if ($aba === 'ips'): ?><button name="acao" value="marcar" class="sec">Marcar como excluídos</button><?php endif ?>
      <?php if ($aba === 'excluidos'): ?><button name="acao" value="desmarcar" class="sec">Desmarcar</button><?php endif ?>
      <?php endif ?>
      <span id="contagem"></span>
    </div>
    <textarea id="saida" readonly hidden></textarea>
    <div class="rolagem"><table>
      <thead><tr><th><input type="checkbox" id="todos" title="Marcar todos"></th><th>IP</th><th>Localização</th><th>Suspeita</th><th>Cliques Ads</th><th>Visitas</th><th>Tempo médio</th><th>Dispositivo</th><th>Provedor</th><th>Motivos</th><th>Última</th></tr></thead>
      <tbody>
      <?php
      // Já excluídos: 10 por página (os ainda não excluídos aparecem todos).
      $visiveis = array_values(array_filter($ips, fn($i) => !($i['nivel'] === 'baixo' && (int)$i['cliques_ads'] < 1)));
      $pendentes = array_values(array_filter($visiveis, fn($i) => !$i['excluido']));
      $jaExcl = array_values(array_filter($visiveis, fn($i) => $i['excluido']));
      $porPag = 10;
      $totPag = max(1, (int)ceil(count($jaExcl) / $porPag));
      $pag = max(1, min($totPag, (int)($_GET['pag'] ?? 1)));
      $listaIps = $aba === 'excluidos' ? array_slice($jaExcl, ($pag - 1) * $porPag, $porPag) : $pendentes;
      if (!$listaIps): ?>
        <tr><td colspan="11"><?= $aba === 'excluidos' ? 'Nenhum IP excluído no período.' : 'Nenhum IP pendente no período.' ?></td></tr>
      <?php endif;
      foreach ($listaIps as $i):
          $auto = $i['nivel'] === 'alto' && !$i['excluido'] && !$i['compartilhado']; ?>
        <tr class="<?= $i['excluido'] ? 'excluido' : '' ?>">
          <td><input type="checkbox" name="ips[]" value="<?= h($i['ip']) ?>" <?= $i['compartilhado'] ? 'data-compartilhado="1"' : '' ?> <?= $auto ? 'checked' : '' ?>></td>
          <td><a href="<?= h($url(['ip' => $i['ip']])) ?>"><?= h($i['ip']) ?></a>
            <?php if ($i['excluido']): ?><small class="tag">já excluído<?= ($origensExcl[$i['ip']] ?? '') === 'auto' ? ' (auto)' : '' ?></small><?php endif ?>
            <?php if ($i['compartilhado']): ?><small class="tag aviso" title="Pode ser operadora de celular/CGNAT: bloquear pode barrar clientes reais">⚠ IP compartilhado</small><?php endif ?></td>
          <td class="peq"><?= h(hv_geo($i['ip'])) ?: '—' ?><?= $i['fora_area'] ? ' <small class="tag aviso">fora da área</small>' : '' ?></td>
          <td><span class="nivel <?= h($i['nivel']) ?>"><?= $i['nivel'] === 'google' ? 'robô do Google (normal)' : h($i['nivel']) ?></span></td>
          <td><?= (int)$i['cliques_ads'] ?></td>
          <td><?= (int)$i['visitas'] ?></td>
          <td><?= $i['media_ms'] !== null ? number_format((float)$i['media_ms'] / 1000, 1, ',', '') . ' s' : '—' ?></td>
          <td><?= h($i['dispositivos']) ?></td>
          <td class="peq"><?php if ($i['asn']['org'] !== ''): ?><b><?= h($i['asn']['org']) ?></b><br><?php endif ?><?= $i['host'] === null ? '<i>verificando…</i>' : (h($i['host']) ?: '<i>sem nome</i>') ?><?= $i['datacenter'] ? ' <small class="tag ruim">datacenter</small>' : '' ?><?= $i['vpn'] ? ' <small class="tag ruim">VPN</small>' : '' ?></td>
          <td class="peq"><?= h(implode('; ', $i['motivos'])) ?></td>
          <td class="peq"><?= hv_data((int)$i['ultima']) ?></td>
        </tr>
      <?php endforeach ?>
      </tbody>
    </table></div>
    <?php if ($aba === 'excluidos' && $totPag > 1):
        $lk = fn(int $p) => h($url(['pag' => $p > 1 ? $p : null])); ?>
    <nav class="paginas" aria-label="Páginas dos IPs já excluídos">
      <span><?= count($jaExcl) ?> IPs · página <?= $pag ?> de <?= $totPag ?></span>
      <?php if ($pag > 1): ?><a href="<?= $lk($pag - 1) ?>">‹ Anterior</a><?php endif ?>
      <?php for ($p = 1; $p <= $totPag; $p++):
          if ($totPag > 9 && $p !== 1 && $p !== $totPag && abs($p - $pag) > 2) { if (abs($p - $pag) === 3) echo '<span>…</span>'; continue; } ?>
        <a href="<?= $lk($p) ?>" class="<?= $p === $pag ? 'ativo' : '' ?>"><?= $p ?></a>
      <?php endfor ?>
      <?php if ($pag < $totPag): ?><a href="<?= $lk($pag + 1) ?>">Próxima ›</a><?php endif ?>
    </nav>
    <?php endif ?>
  </form>

<?php elseif ($aba === 'visitas'):
    $origem = array_key_exists($_GET['origem'] ?? '', $nomesOrigem) ? $_GET['origem'] : '';
    $f = [
        'campanha' => is_string($_GET['campanha'] ?? null) ? $_GET['campanha'] : '',
        'palavra' => is_string($_GET['palavra'] ?? null) ? $_GET['palavra'] : '',
        'rede' => is_string($_GET['rede'] ?? null) ? $_GET['rede'] : '',
    ];
    $resultado = in_array($_GET['resultado'] ?? '', ['conversao', 'sem_contato', 'suspeito', 'fora'], true) ? $_GET['resultado'] : '';
    $where = ['ts >= ?']; $par = [$desde];
    if ($origem !== '') { $where[] = 'origem = ?'; $par[] = $origem; }
    foreach ($f as $col => $val) if ($val !== '') { $where[] = "$col = ?"; $par[] = $val; }
    if ($resultado === 'conversao') $where[] = '(whatsapp + ligacao + formulario) > 0';
    if ($resultado === 'sem_contato') $where[] = '(whatsapp + ligacao + formulario) = 0';
    $todas = hv_q('SELECT * FROM visitas WHERE ' . implode(' AND ', $where) . ' ORDER BY ts DESC LIMIT 3000', $par)->fetchAll();
    if ($resultado === 'suspeito') $todas = array_values(array_filter($todas, fn($v) => isset($susp[$v['ip']])));
    if ($resultado === 'fora') $todas = array_values(array_filter($todas, fn($v) => hv_fora_area($v['ip'])));
    // Localização: opções tiradas das visitas do período (com a quantidade de visitas de cada uma).
    $locais = [];
    foreach (hv_q('SELECT ip, COUNT(*) c FROM visitas WHERE ts >= ? GROUP BY ip', [$desde]) as $lv) {
        $nomeLocal = hv_geo($lv['ip']) ?: '(desconhecida)';
        $locais[$nomeLocal] = ($locais[$nomeLocal] ?? 0) + (int)$lv['c'];
    }
    arsort($locais);
    $local = is_string($_GET['local'] ?? null) && isset($locais[$_GET['local']]) ? $_GET['local'] : '';
    if ($local !== '') $todas = array_values(array_filter($todas, fn($v) => (hv_geo($v['ip']) ?: '(desconhecida)') === $local));
    $lista = array_slice($todas, 0, 500);
    $agrupar = !empty($_GET['agrupar']);
    $opcoes = fn(string $col) => hv_q("SELECT DISTINCT $col FROM visitas WHERE ts >= ? AND $col != '' ORDER BY $col LIMIT 300", [$desde])->fetchAll(PDO::FETCH_COLUMN); ?>
  <p class="filtros">Origem:
    <a href="<?= h($url(['origem' => null, 'agrupar' => $agrupar ? 1 : null])) ?>" class="<?= $origem === '' ? 'ativo' : '' ?>">todas</a>
    <?php foreach ($nomesOrigem as $k => $n): ?><a href="<?= h($url(['origem' => $k, 'agrupar' => $agrupar ? 1 : null])) ?>" class="<?= $origem === $k ? 'ativo' : '' ?>"><?= h($n) ?></a><?php endforeach ?>
  </p>
  <form method="get" class="filtros-form">
    <input type="hidden" name="dias" value="<?= $dias ?>"><input type="hidden" name="aba" value="visitas">
    <?php if ($origem !== ''): ?><input type="hidden" name="origem" value="<?= h($origem) ?>"><?php endif ?>
    <label>Campanha<select name="campanha"><option value="">todas</option><?php foreach ($opcoes('campanha') as $o): ?><option <?= $o === $f['campanha'] ? 'selected' : '' ?>><?= h($o) ?></option><?php endforeach ?></select></label>
    <label>Palavra-chave<select name="palavra"><option value="">todas</option><?php foreach ($opcoes('palavra') as $o): ?><option <?= $o === $f['palavra'] ? 'selected' : '' ?>><?= h($o) ?></option><?php endforeach ?></select></label>
    <label>Rede<select name="rede"><option value="">todas</option><?php foreach ($opcoes('rede') as $o): ?><option value="<?= h($o) ?>" <?= $o === $f['rede'] ? 'selected' : '' ?>><?= h(hv_nome_rede($o)) ?></option><?php endforeach ?></select></label>
    <label>Localização<select name="local"><option value="">todas</option><?php foreach ($locais as $nomeLocal => $qtd): ?><option value="<?= h($nomeLocal) ?>" <?= $nomeLocal === $local ? 'selected' : '' ?>><?= h($nomeLocal) ?> (<?= $qtd ?>)</option><?php endforeach ?></select></label>
    <label>Resultado<select name="resultado">
      <?php foreach (['' => 'todos', 'conversao' => 'só conversões', 'sem_contato' => 'sem contato', 'suspeito' => 'só suspeitos', 'fora' => 'fora da área'] as $k => $n): ?><option value="<?= $k ?>" <?= $k === $resultado ? 'selected' : '' ?>><?= $n ?></option><?php endforeach ?>
    </select></label>
    <button>Filtrar</button>
    <label class="check agrupar-ip"><input type="checkbox" name="agrupar" value="1" <?= $agrupar ? 'checked' : '' ?> onchange="this.form.submit()"> Agrupar o mesmo IP</label>
    <?php if ($resultado !== '' || $local !== '' || array_filter($f)): ?><a href="<?= h('?' . http_build_query(array_filter(['dias' => $dias, 'aba' => 'visitas', 'origem' => $origem, 'agrupar' => $agrupar ? 1 : null]))) ?>">limpar filtros</a><?php endif ?>
  </form>
  <?php if ($agrupar):
      $porIp = [];
      foreach ($todas as $v) {
          $g = &$porIp[$v['ip']];
          $g ??= ['ip' => $v['ip'], 'visitas' => 0, 'primeira' => $v['ts'], 'ultima' => $v['ts'], 'ads' => 0, 'origens' => [], 'disp' => [], 'tempo' => 0, 'comjs' => 0, 'inter' => 0, 'conv' => 0, 'palavras' => []];
          $g['visitas']++;
          $g['primeira'] = min($g['primeira'], $v['ts']); $g['ultima'] = max($g['ultima'], $v['ts']);
          if ($v['origem'] === 'google_ads') $g['ads']++;
          $g['origens'][$nomesOrigem[$v['origem']] ?? $v['origem']] = 1;
          $g['disp'][$v['dispositivo']] = 1;
          if ($v['js']) { $g['comjs']++; $g['tempo'] += (int)$v['duracao_ms']; $g['inter'] += (int)$v['interacoes']; }
          if ($v['whatsapp'] + $v['ligacao'] + $v['formulario'] > 0) $g['conv']++;
          if ($v['palavra'] !== '') $g['palavras'][$v['palavra']] = 1;
          unset($g);
      }
      usort($porIp, fn($a, $b) => [$b['visitas'], $b['ultima']] <=> [$a['visitas'], $a['ultima']]);
      $porIp = array_slice($porIp, 0, 500); ?>
  <p class="dica"><?= count($todas) >= 3000 ? 'Mais de 3000' : count($todas) ?> visita(s) de <?= count($porIp) ?> IP(s), agrupadas por IP (mais visitas primeiro). Clique no IP para ver cada visita.</p>
  <div class="rolagem"><table>
    <thead><tr><th>IP</th><th>Localização</th><th>Visitas</th><th>Cliques Ads</th><th>Primeira / última</th><th>Origem</th><th>Dispositivo</th><th>Tempo médio</th><th>Interações</th><th>Contato</th><th>Palavras-chave</th><th>Observações</th></tr></thead>
    <tbody>
    <?php foreach ($porIp as $g): ?>
      <tr class="<?= $g['conv'] ? 'conversao' : (isset($susp[$g['ip']]) ? 'suspeita' : '') ?>">
        <td><a href="<?= h($url(['ip' => $g['ip']])) ?>"><?= h($g['ip']) ?></a><?= isset($origensExcl[$g['ip']]) ? ' <small class="tag">já excluído</small>' : '' ?></td>
        <td class="peq"><?= h(hv_geo($g['ip'])) ?: '—' ?></td>
        <td><b><?= $g['visitas'] ?></b></td>
        <td><?= $g['ads'] ?></td>
        <td class="peq"><?= hv_data((int)$g['primeira']) ?><?= $g['primeira'] !== $g['ultima'] ? '<br>' . hv_data((int)$g['ultima']) : '' ?></td>
        <td class="peq"><?= h(implode(', ', array_keys($g['origens']))) ?></td>
        <td class="peq"><?= h(implode(', ', array_keys($g['disp']))) ?></td>
        <td><?= $g['comjs'] ? number_format($g['tempo'] / $g['comjs'] / 1000, 1, ',', '') . ' s' : '—' ?></td>
        <td><?= $g['comjs'] ? $g['inter'] : '—' ?></td>
        <td class="bom-txt"><?= $g['conv'] ? $g['conv'] . 'x' : '' ?></td>
        <td class="peq"><?= h(implode(', ', array_slice(array_keys($g['palavras']), 0, 5))) ?></td>
        <td class="peq"><?= implode('; ', array_filter([isset($susp[$g['ip']]) ? 'IP suspeito' : '', hv_fora_area($g['ip']) ? 'fora da área' : ''])) ?></td>
      </tr>
    <?php endforeach ?>
    <?php if (!$porIp): ?><tr><td colspan="12">Nenhuma visita no período.</td></tr><?php endif ?>
    </tbody>
  </table></div>
  <?php else: ?>
  <p class="dica"><?= count($todas) >= 3000 ? 'Mais de 3000' : count($todas) ?> visita(s) encontradas<?= count($todas) > 500 ? '; mostrando as 500 mais recentes' : '' ?>. Linhas verdes = conversão (chamou no WhatsApp, ligou ou enviou formulário).</p>
  <?php include __DIR__ . '/tabela-visitas.php'; ?>
  <?php endif ?>

<?php elseif ($aba === 'campanhas'):
    $grupos = [];
    foreach (hv_q("SELECT ip, campanha, palavra, rede, js, duracao_ms, (whatsapp+ligacao+formulario > 0) conv FROM visitas WHERE origem='google_ads' AND ts >= ?", [$desde]) as $v) {
        $k = $v['campanha'] . "\x1f" . $v['palavra'] . "\x1f" . $v['rede'];
        $g = &$grupos[$k];
        $g ??= ['campanha' => $v['campanha'], 'palavra' => $v['palavra'], 'rede' => $v['rede'], 'cliques' => 0, 'susp' => 0, 'conv' => 0, 'fora' => 0, 'tempo' => 0, 'comjs' => 0];
        $g['cliques']++;
        if (isset($susp[$v['ip']])) $g['susp']++;
        if ($v['conv']) $g['conv']++;
        if (hv_fora_area($v['ip'])) $g['fora']++;
        if ($v['js']) { $g['comjs']++; $g['tempo'] += (int)$v['duracao_ms']; }
        unset($g);
    }
    usort($grupos, fn($a, $b) => $b['cliques'] <=> $a['cliques']); ?>
  <p class="dica">Cliques do anúncio no período, agrupados por campanha, palavra-chave e rede (vêm do sufixo do URL final). Clique em uma linha para ver as visitas. Cliques sem campanha/palavra são de antes do sufixo ou de anúncios sem ele.</p>
  <div class="rolagem"><table>
    <thead><tr><th>Campanha</th><th>Palavra-chave</th><th>Rede</th><th>Cliques</th><th>Suspeitos</th><th>Conversões</th><th>Fora da área</th><th>Tempo médio</th></tr></thead>
    <tbody>
    <?php foreach ($grupos as $g):
        $link = $url(['aba' => 'visitas', 'origem' => 'google_ads', 'campanha' => $g['campanha'] ?: null, 'palavra' => $g['palavra'] ?: null, 'rede' => $g['rede'] ?: null]); ?>
      <tr class="clicavel" data-href="<?= h($link) ?>">
        <td><a href="<?= h($link) ?>"><?= h($g['campanha'] ?: '(sem campanha)') ?></a></td>
        <td><?= h($g['palavra'] ?: '—') ?></td>
        <td class="peq"><?= h(hv_nome_rede($g['rede'])) ?></td>
        <td><?= $g['cliques'] ?></td>
        <td class="<?= $g['susp'] ? 'ruim-txt' : '' ?>"><?= $g['susp'] ?> <small><?= $pct($g['susp'], $g['cliques']) ?></small></td>
        <td class="<?= $g['conv'] ? 'bom-txt' : '' ?>"><?= $g['conv'] ?> <small><?= $pct($g['conv'], $g['cliques']) ?></small></td>
        <td><?= $g['fora'] ?></td>
        <td><?= $g['comjs'] ? number_format($g['tempo'] / $g['comjs'] / 1000, 1, ',', '') . ' s' : '—' ?></td>
      </tr>
    <?php endforeach ?>
    <?php if (!$grupos): ?><tr><td colspan="8">Nenhum clique do anúncio no período.</td></tr><?php endif ?>
    </tbody>
  </table></div>
  <p class="dica">Rede: Pesquisa Google = resultados do Google; Parceiros de pesquisa = outros sites de busca do Google, onde costuma haver mais clique inválido.</p>

<?php elseif ($aba === 'auto'):
    if (hv_ajuste('auto_token', '') === '') hv_salvar_ajuste('auto_token', bin2hex(random_bytes(24)));
    $painelUrl = ($https ? 'https' : 'http') . '://' . preg_replace('/[^a-z0-9.\-:]/i', '', (string)($_SERVER['HTTP_HOST'] ?? 'hidroprdesentupidora.com.br')) . '/admin/api.php';
    $script = strtr(require __DIR__ . '/script-modelo.php', ['{{PAINEL}}' => $painelUrl, '{{TOKEN}}' => hv_ajuste('auto_token')]);
    $ativo = hv_ajuste('auto_ativo', '1') === '1';
    $contato = (int)hv_ajuste('auto_ultimo_contato', '0');
    $agora = hv_ips_para_excluir();
    $nAuto = (int)hv_q("SELECT COUNT(*) FROM excluidos WHERE origem='auto'")->fetchColumn(); ?>
  <section class="texto largo">
    <h2>Exclusão automática de IPs no Google Ads</h2>
    <p>Um script dentro da sua conta do Google Ads consulta este painel <b>a cada hora</b>, exclui os IPs suspeitos nas campanhas de Pesquisa ativas e avisa o painel, que marca cada IP como "já excluído".</p>
    <div class="cards">
      <div class="<?= $ativo ? 'bom' : 'ruim' ?>"><span><?= $ativo ? 'Ligada' : 'Pausada' ?></span>situação</div>
      <div><span><?= count($agora) ?></span>IPs na fila para excluir agora</div>
      <div><span><?= $nAuto ?></span>IPs excluídos pelo script</div>
      <div><span style="font-size:18px"><?= $contato ? hv_data($contato) : 'nunca' ?></span>último contato do script</div>
    </div>
    <?php if ($r0 = hv_ajuste('auto_ultimo_resultado')): ?><p class="dica">Último resultado: <?= h($r0) ?></p><?php endif ?>

    <h3>Regras</h3>
    <ul>
      <li>Entram só IPs de suspeita <b>alta</b> que clicaram no anúncio nos últimos 7 dias e ainda não foram excluídos. Robôs do Google nunca entram.</li>
      <li>IP compartilhado (celular/CGNAT) só entra em caso extremo: muitos cliques em 24 h, sem nenhuma interação e sem contato.</li>
      <li>Limite de 500 IPs por campanha. Quando enche, o script libera primeiro os IPs que ele mesmo excluiu há mais tempo. Os que você excluiu na mão nunca são removidos.</li>
    </ul>
    <form method="post" class="estreito">
      <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>"><input type="hidden" name="acao" value="auto_salvar">
      <label class="check"><input type="checkbox" name="ativo" value="1" <?= $ativo ? 'checked' : '' ?>> Exclusão automática ligada</label>
      <label>IP compartilhado entra a partir de quantos cliques em 24 h?<input type="number" name="limiar" min="5" max="500" value="<?= (int)hv_ajuste('auto_limiar_compartilhado', '20') ?>"></label>
      <button>Salvar</button>
    </form>

    <h3>Instalar o script (uma vez só)</h3>
    <ol>
      <li>Clique em <b>Copiar script</b> abaixo.</li>
      <li>No Google Ads: <b>Ferramentas</b> › <b>Ações em massa</b> › <b>Scripts</b> › botão <b>+</b> › <b>Novo script</b>.</li>
      <li>Apague o conteúdo que vem pronto, cole o script e dê um nome (ex.: <i>Hidro PR - exclusão de IPs</i>).</li>
      <li>Clique em <b>Autorizar</b> e permita o acesso com a sua conta Google.</li>
      <li>Clique em <b>Visualizar</b> (não altera nada) e confira o registro: ele mostra quais IPs seriam excluídos.</li>
      <li>Se estiver tudo certo, clique em <b>Salvar</b>, depois em <b>Executar</b>, e em <b>Frequência</b> escolha <b>A cada hora</b>.</li>
    </ol>
    <p><button type="button" id="copiar-script">📋 Copiar script</button> <span id="script-ok" class="bom-txt"></span></p>
    <textarea id="script" class="script" readonly rows="14"><?= h($script) ?></textarea>
    <form method="post" onsubmit="return confirm('Gerar novo código? O script instalado no Google Ads para de funcionar até você colar o novo.')">
      <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>"><input type="hidden" name="acao" value="auto_token">
      <p class="dica">O script tem um código secreto que dá acesso só à lista de IPs. Se achar que ele vazou, <button class="link-escuro">gere um novo código</button>.</p>
    </form>
    <?php if ($agora): ?>
      <h3>Fila atual (<?= count($agora) ?>)</h3>
      <p class="dica"><?= h(implode(' · ', array_slice($agora, 0, 60))) ?><?= count($agora) > 60 ? ' …' : '' ?></p>
    <?php endif ?>
  </section>

<?php elseif ($aba === 'area'): ?>
  <section class="texto">
    <h2>Área atendida</h2>
    <p>Cliques do anúncio cuja localização aproximada fica <b>fora</b> destas cidades recebem a etiqueta <b>fora da área</b> e 1 ponto a mais de suspeita. Cliques de fora do Brasil também contam como fora da área.</p>
    <form method="post">
      <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>"><input type="hidden" name="acao" value="salvar_area">
      <label>Uma cidade por linha<textarea name="cidades" rows="12" class="area"><?= h(hv_area_texto()) ?></textarea></label>
      <button>Salvar</button>
    </form>
    <p class="dica">Atenção: em internet de celular, a localização costuma apontar a cidade da central da operadora (ex.: Curitiba ou São Paulo), mesmo com a pessoa em Londrina. Por isso "fora da área" sozinho não marca o IP para bloqueio, só soma 1 ponto. Acentos e maiúsculas não importam. Deixe vazio para desligar.</p>
  </section>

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
<script src="painel.js?v=4"></script>
</body></html>
