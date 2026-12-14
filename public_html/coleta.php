<?php
/** Recebe do navegador o tempo na página e as interações de uma visita já registrada. */
declare(strict_types=1);

http_response_code(204);
header('Cache-Control: no-store');
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') exit;
$raw = (string)file_get_contents('php://input', false, null, 0, 2048);
$d = json_decode($raw, true);
if (!is_array($d) || !is_string($d['id'] ?? null) || !preg_match('/^[a-f0-9]{32}$/', $d['id'])) exit;

$n = fn(string $k, int $max) => max(0, min($max, (int)($d[$k] ?? 0)));
$s = fn(string $k, int $max) => mb_substr(preg_replace('/[^\w\s\/:+.\-x]/u', '', is_string($d[$k] ?? null) ? $d[$k] : '') ?? '', 0, $max);

try {
    require __DIR__ . '/admin/lib.php';
    hv_q('UPDATE visitas SET js=1,
            duracao_ms=MAX(duracao_ms, ?), interacoes=MAX(interacoes, ?), rolagem=MAX(rolagem, ?),
            whatsapp=MAX(whatsapp, ?), ligacao=MAX(ligacao, ?), formulario=MAX(formulario, ?),
            automacao=MAX(automacao, ?), tela=?, fuso=?, idioma=?, visto_ts=?
          WHERE vid=? AND ts > ?', [
        $n('d', 3600000), $n('i', 100000), $n('s', 100),
        $n('wa', 50), $n('tel', 50), $n('form', 50), $n('wd', 1),
        $s('w', 20), $s('tz', 40), $s('lang', 20), time(),
        $d['id'], time() - 86400,
    ]);
} catch (Throwable $e) {
    error_log('Hidro PR antifraude (coleta): ' . $e->getMessage());
}
