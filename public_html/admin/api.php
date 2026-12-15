<?php
/**
 * Hidro PR — endereço usado pelo script do Google Ads (exclusão automática de IPs).
 * Sem sessão: autenticado por um código secreto gerado no painel (aba Exclusão automática).
 *   acao=lista      -> IPs para excluir agora e IPs excluídos automaticamente (mais antigos primeiro)
 *   acao=confirmar  -> o script informa o que adicionou/removeu no Google Ads
 */
declare(strict_types=1);
require __DIR__ . '/lib.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Robots-Tag: noindex, nofollow');

function responder(int $codigo, array $dados): void
{
    http_response_code($codigo);
    echo json_encode($dados, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') responder(405, ['erro' => 'use POST']);
try {
    hv_db();
    hv_migrar();
} catch (Throwable $e) {
    responder(500, ['erro' => 'banco indisponível']);
}

$token = hv_ajuste('auto_token', '');
$enviado = (string)($_POST['token'] ?? '');
if ($token === '' || strlen($enviado) < 32 || !hash_equals($token, $enviado)) {
    usleep(500000);
    responder(403, ['erro' => 'código inválido']);
}
if (hv_ajuste('auto_ativo', '1') !== '1') responder(200, ['ips' => [], 'antigos' => [], 'pausado' => true]);

$acao = (string)($_POST['acao'] ?? '');
hv_salvar_ajuste('auto_ultimo_contato', (string)time());

if ($acao === 'lista') {
    $antigos = hv_q("SELECT ip FROM excluidos WHERE origem='auto' ORDER BY ts ASC")->fetchAll(PDO::FETCH_COLUMN);
    responder(200, [
        'ips' => array_slice(hv_ips_para_excluir(), 0, HV_LIMITE_IPS_CAMPANHA),
        'antigos' => $antigos,
        'limite' => HV_LIMITE_IPS_CAMPANHA,
    ]);
}

if ($acao === 'confirmar') {
    $ips = function (string $campo): array {
        $v = json_decode((string)($_POST[$campo] ?? '[]'), true);
        return is_array($v) ? array_values(array_filter($v, fn($i) => is_string($i) && filter_var($i, FILTER_VALIDATE_IP))) : [];
    };
    $add = $ips('adicionados');
    $rem = $ips('removidos');
    $ja = $ips('existentes'); // já estavam excluídos no Google Ads (ex.: manualmente): marca para sair da lista
    foreach ($add as $ip) hv_q("INSERT OR REPLACE INTO excluidos (ip, ts, origem) VALUES (?,?,'auto')", [$ip, time()]);
    foreach ($ja as $ip) hv_q("INSERT OR IGNORE INTO excluidos (ip, ts, origem) VALUES (?,?,'manual')", [$ip, time()]);
    foreach ($rem as $ip) hv_q("DELETE FROM excluidos WHERE ip=? AND origem='auto'", [$ip]);
    $resumo = (new DateTime('now', new DateTimeZone(HV_TZ)))->format('d/m H:i') . ' | +' . count($add) . ' excluídos, -' . count($rem) . ' liberados'
        . ' | ' . hv_cut((string)($_POST['resumo'] ?? ''), 300);
    hv_salvar_ajuste('auto_ultimo_resultado', $resumo);
    responder(200, ['ok' => true]);
}

responder(400, ['erro' => 'ação desconhecida']);
