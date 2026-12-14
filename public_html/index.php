<?php
/**
 * Hidro PR — entrega a página inicial (index.html) e registra a visita
 * para o monitor antifraude. Se o registro falhar, o site abre normalmente.
 */
declare(strict_types=1);

$html = @file_get_contents(__DIR__ . '/index.html');
if ($html === false) {
    http_response_code(503);
    exit('Site em manutenção. Ligue (43) 98829-4798.');
}

$vid = '';
try {
    require __DIR__ . '/admin/lib.php';
    $vid = hv_registrar_visita();
} catch (Throwable $e) {
    error_log('Hidro PR antifraude: ' . $e->getMessage());
}

header('Content-Type: text/html; charset=UTF-8');
header('Cache-Control: no-cache, private');
$tag = '<script>window.HV_ID=' . json_encode($vid) . ';</script><script src="/antifraude.js?v=1" defer></script>' . "\n";
$pos = strripos($html, '</body>');
echo $pos === false ? $html . $tag : substr_replace($html, $tag, $pos, 0);
