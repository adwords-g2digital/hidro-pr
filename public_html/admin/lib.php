<?php
/**
 * Hidro PR — monitor antifraude de cliques.
 * Biblioteca compartilhada: banco SQLite (criado sozinho), registro de visitas
 * e regras de suspeita. Nenhuma configuração de banco é necessária.
 */
declare(strict_types=1);

const HV_RETENCAO_DIAS = 90;          // visitas mais antigas são apagadas (LGPD: minimização)
const HV_TZ = 'America/Sao_Paulo';

/** Pasta dos dados: fora do public_html quando possível; senão, pasta protegida. */
function hv_data_dir(): string
{
    static $dir = null;
    if ($dir !== null) return $dir;
    $candidatos = [];
    $root = $_SERVER['DOCUMENT_ROOT'] ?? '';
    if ($root !== '') $candidatos[] = dirname(rtrim($root, '/')) . '/hidropr-antifraude-dados';
    $candidatos[] = dirname(__DIR__) . '/_dados_antifraude';
    foreach ($candidatos as $c) {
        if (is_dir($c) || @mkdir($c, 0700, true)) {
            if (is_writable($c)) {
                if (str_contains($c, '_dados_antifraude') && !is_file("$c/.htaccess")) {
                    @file_put_contents("$c/.htaccess", "Require all denied\nDeny from all\n");
                    @file_put_contents("$c/index.html", '');
                }
                return $dir = $c;
            }
        }
    }
    throw new RuntimeException('Sem pasta gravável para os dados do monitor.');
}

function hv_db(): PDO
{
    static $pdo = null;
    if ($pdo) return $pdo;
    $pdo = new PDO('sqlite:' . hv_data_dir() . '/visitas.sqlite', null, null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_TIMEOUT => 5,
    ]);
    $pdo->exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;');
    $pdo->exec(<<<SQL
CREATE TABLE IF NOT EXISTS visitas (
  id INTEGER PRIMARY KEY,
  vid TEXT NOT NULL UNIQUE,
  ts INTEGER NOT NULL,
  ip TEXT NOT NULL,
  ua TEXT NOT NULL DEFAULT '',
  dispositivo TEXT NOT NULL DEFAULT '',
  sistema TEXT NOT NULL DEFAULT '',
  origem TEXT NOT NULL,
  clique_id TEXT NOT NULL DEFAULT '',
  referer TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL DEFAULT '',
  campanha TEXT NOT NULL DEFAULT '',
  palavra TEXT NOT NULL DEFAULT '',
  rede TEXT NOT NULL DEFAULT '',
  robo TEXT NOT NULL DEFAULT '',
  js INTEGER NOT NULL DEFAULT 0,
  duracao_ms INTEGER NOT NULL DEFAULT 0,
  interacoes INTEGER NOT NULL DEFAULT 0,
  rolagem INTEGER NOT NULL DEFAULT 0,
  whatsapp INTEGER NOT NULL DEFAULT 0,
  ligacao INTEGER NOT NULL DEFAULT 0,
  formulario INTEGER NOT NULL DEFAULT 0,
  automacao INTEGER NOT NULL DEFAULT 0,
  tela TEXT NOT NULL DEFAULT '',
  fuso TEXT NOT NULL DEFAULT '',
  idioma TEXT NOT NULL DEFAULT '',
  visto_ts INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_visitas_ts ON visitas(ts);
CREATE INDEX IF NOT EXISTS ix_visitas_ip ON visitas(ip, ts);
CREATE TABLE IF NOT EXISTS ip_info (ip TEXT PRIMARY KEY, host TEXT NOT NULL DEFAULT '', checado INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS excluidos (ip TEXT PRIMARY KEY, ts INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS ajustes (chave TEXT PRIMARY KEY, valor TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tentativas (ip TEXT NOT NULL, ts INTEGER NOT NULL);
SQL);
    return $pdo;
}

function hv_q(string $sql, array $p = []): PDOStatement
{
    $st = hv_db()->prepare($sql);
    $st->execute($p);
    return $st;
}

function hv_ip(): string
{
    // Somente REMOTE_ADDR: cabeçalhos como X-Forwarded-For podem ser falsificados.
    $ip = (string)($_SERVER['REMOTE_ADDR'] ?? '');
    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
}

function hv_cut(?string $s, int $n): string
{
    $s = trim((string)$s);
    return mb_substr(preg_replace('/[\x00-\x1F\x7F]/u', '', $s) ?? '', 0, $n);
}

/** Robôs conhecidos. Robôs do Google são normais (verificam o anúncio) e nunca entram na lista de bloqueio. */
function hv_robo(string $ua): string
{
    if ($ua === '') return 'sem identificação';
    if (preg_match('/AdsBot-Google|Googlebot|Mediapartners-Google|Google-InspectionTool|APIs-Google|FeedFetcher-Google|Google-Read-Aloud|GoogleOther|Storebot-Google|Google-Safety/i', $ua)) return 'google';
    if (preg_match('/bingbot|adidxbot|BingPreview/i', $ua)) return 'bing';
    if (preg_match('/headless|phantomjs|selenium|puppeteer|playwright|webdriver|electron/i', $ua)) return 'navegador automatizado';
    if (preg_match('/bot\b|bot\/|crawl|spider|slurp|curl|wget|python|java\/|go-http|httpclient|scrapy|axios|node-fetch|okhttp|libwww|facebookexternalhit|preview|monitor|uptime|lighthouse|ahrefs|semrush|mj12|dotbot|petalbot|bytespider|gptbot|claudebot|ccbot|dataforseo|censys|zgrab|masscan/i', $ua)) return 'robô';
    return '';
}

/** [dispositivo, sistema/navegador] a partir do user agent. */
function hv_dispositivo(string $ua): array
{
    $disp = 'computador';
    if (preg_match('/iPad|Tablet|(Android(?!.*Mobile))/i', $ua)) $disp = 'tablet';
    elseif (preg_match('/Mobi|iPhone|Android|Windows Phone/i', $ua)) $disp = 'celular';
    $so = match (true) {
        (bool)preg_match('/iPhone|iPad|iOS/i', $ua) => 'iOS',
        (bool)preg_match('/Android/i', $ua) => 'Android',
        (bool)preg_match('/Windows/i', $ua) => 'Windows',
        (bool)preg_match('/Mac OS X|Macintosh/i', $ua) => 'Mac',
        (bool)preg_match('/Linux/i', $ua) => 'Linux',
        default => '?',
    };
    $nav = match (true) {
        (bool)preg_match('/SamsungBrowser/i', $ua) => 'Samsung',
        (bool)preg_match('/Edg\//i', $ua) => 'Edge',
        (bool)preg_match('/OPR\//i', $ua) => 'Opera',
        (bool)preg_match('/CriOS|Chrome\//i', $ua) => 'Chrome',
        (bool)preg_match('/FxiOS|Firefox\//i', $ua) => 'Firefox',
        (bool)preg_match('/Safari\//i', $ua) => 'Safari',
        default => '?',
    };
    return [$disp, "$so · $nav"];
}

/** Classifica a origem da visita. */
function hv_origem(array $get, string $referer): array
{
    foreach (['gclid', 'gbraid', 'wbraid'] as $k) {
        if (!empty($get[$k]) && is_string($get[$k])) return ['google_ads', $k . ':' . hv_cut($get[$k], 120)];
    }
    $host = strtolower((string)parse_url($referer, PHP_URL_HOST));
    $meu = strtolower((string)($_SERVER['HTTP_HOST'] ?? ''));
    $utm = strtolower(is_string($get['utm_source'] ?? null) ? $get['utm_source'] : '');
    if ($utm !== '' && preg_match('/google|adwords/', $utm) && strtolower((string)($get['utm_medium'] ?? '')) === 'cpc') return ['google_ads', 'utm'];
    if ($host === '') return [$utm !== '' ? 'outro' : 'direto', $utm];
    $semWww = preg_replace('/^www\./', '', $host);
    if ($meu !== '' && $semWww === preg_replace('/^www\./', '', $meu)) return ['interno', ''];
    if (preg_match('/(^|\.)(google|bing|yahoo|duckduckgo|ecosia|yandex|baidu)\./', $host)) return ['organico', $host];
    if (preg_match('/facebook|instagram|fb\.|t\.co$|twitter|x\.com|linkedin|tiktok|youtube|whatsapp|pinterest/', $host)) return ['rede_social', $host];
    return ['outro', $host];
}

/** Registra a visita no momento em que a página é entregue (funciona até para robôs sem JavaScript). */
function hv_registrar_visita(): string
{
    $vid = bin2hex(random_bytes(16));
    $ua = hv_cut($_SERVER['HTTP_USER_AGENT'] ?? '', 400);
    $ref = hv_cut($_SERVER['HTTP_REFERER'] ?? '', 400);
    [$origem, $clique] = hv_origem($_GET, $ref);
    [$disp, $so] = hv_dispositivo($ua);
    $g = fn(string $k) => hv_cut(is_string($_GET[$k] ?? null) ? $_GET[$k] : '', 120);
    hv_q('INSERT INTO visitas (vid, ts, ip, ua, dispositivo, sistema, origem, clique_id, referer, url, campanha, palavra, rede, robo, visto_ts)
          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', [
        $vid, time(), hv_ip(), $ua, $disp, $so, $origem, $clique, $ref,
        hv_cut($_SERVER['REQUEST_URI'] ?? '/', 400),
        $g('cmp') ?: $g('utm_campaign'), $g('kw') ?: $g('utm_term'), $g('net'), hv_robo($ua), time(),
    ]);
    return $vid;
}

/* ---------- Análise ---------- */

const HV_PADRAO_DATACENTER_ASN = '/hosting|host\b|cloud|data ?cent|datacenter|server|vps|dedicated|colocation|datapacket|cdn|amazon|google llc|microsoft|digitalocean|linode|akamai|ovh|hetzner|contabo|vultr|choopa|leaseweb|scaleway|oracle|alibaba|tencent|m247|hostinger|locaweb|kinghost|hostgator|hostdime|clouvider|psychz|quadranet|zenlayer|cogent|hurricane|vpn|proxy|surfshark|mullvad|packethub|tzulo|g-core|gcore/i';
const HV_PADRAO_DATACENTER = '/amazonaws|compute\.|googleusercontent|1e100\.net|azure|cloudapp|microsoft|digitalocean|linode|akamai|ovh|hetzner|contabo|vultr|choopa|leaseweb|scaleway|oraclecloud|alibaba|aliyun|tencent|m247|hostinger|locaweb|kinghost|hostgator|hostdime|dedicated|dedicado|\bvps|servidor|server|\bcolo\b|datacenter|datacamp|cdn77|ovpn|vpn|proxy|tor-exit|clouvider|psychz|quadranet|serverion|stark-industries|zenlayer/i';

/** Verifica o DNS reverso (nome do provedor) dos IPs ainda não consultados. */
function hv_checar_hosts(array $ips, int $limite = 12): void
{
    $feitos = 0;
    foreach ($ips as $ip) {
        if ($feitos >= $limite) break;
        $existe = hv_q('SELECT 1 FROM ip_info WHERE ip=?', [$ip])->fetchColumn();
        if ($existe) continue;
        $h = @gethostbyaddr($ip);
        $host = ($h && $h !== $ip) ? strtolower(hv_cut($h, 200)) : '';
        hv_q('INSERT OR REPLACE INTO ip_info (ip, host, checado) VALUES (?,?,?)', [$ip, $host, time()]);
        $feitos++;
    }
}

/**
 * Agrupa as visitas por IP e calcula a pontuação de suspeita.
 * Retorna lista ordenada da mais suspeita para a menos.
 */
function hv_analisar_ips(int $desde): array
{
    $linhas = hv_q("SELECT ip,
            COUNT(*) AS visitas,
            SUM(origem='google_ads') AS cliques_ads,
            SUM(js=0) AS sem_js,
            SUM(js=1 AND interacoes=0) AS sem_interacao,
            SUM(js=1 AND duracao_ms < 2000) AS rapidas,
            AVG(CASE WHEN js=1 THEN duracao_ms END) AS media_ms,
            SUM(whatsapp + ligacao + formulario) AS contatos,
            SUM(automacao) AS automacao,
            SUM(js=1 AND fuso != '' AND fuso NOT LIKE 'America/%') AS fuso_fora,
            SUM(js=1 AND idioma != '' AND LOWER(idioma) NOT LIKE 'pt%') AS idioma_fora,
            COUNT(DISTINCT ua) AS uas,
            MAX(ts) AS ultima,
            MAX(CASE WHEN robo NOT IN ('', 'google') THEN robo END) AS robo,
            SUM(robo = 'google') AS google_qtd,
            GROUP_CONCAT(DISTINCT dispositivo) AS dispositivos
        FROM visitas WHERE ts >= ? GROUP BY ip", [$desde])->fetchAll();
    $hosts = [];
    foreach (hv_q('SELECT ip, host FROM ip_info')->fetchAll() as $r) $hosts[$r['ip']] = $r['host'];
    $excl = array_flip(hv_q('SELECT ip FROM excluidos')->fetchAll(PDO::FETCH_COLUMN));
    $cliques24 = [];
    foreach (hv_q("SELECT ip, COUNT(*) c FROM visitas WHERE origem='google_ads' AND ts >= ? GROUP BY ip", [time() - 86400])->fetchAll() as $r) $cliques24[$r['ip']] = (int)$r['c'];

    $out = [];
    foreach ($linhas as $r) {
        $ip = $r['ip'];
        $host = $hosts[$ip] ?? null;
        $motivos = [];
        $pts = 0;
        $google = (int)$r['google_qtd'] === (int)$r['visitas'] || ($host && preg_match('/\.(googlebot|google)\.com$/', $host));
        $r['robo'] = (string)($r['robo'] ?? '');
        $c = (int)$r['cliques_ads'];
        $c24 = $cliques24[$ip] ?? 0;
        if ($c >= 3) { $pts += 3; $motivos[] = "$c cliques no anúncio"; }
        elseif ($c == 2) { $pts += 1; $motivos[] = '2 cliques no anúncio'; }
        if ($c24 >= 3) { $pts += 1; $motivos[] = "$c24 cliques em 24 h"; }
        if ((int)$r['sem_js'] > 0 && (int)$r['sem_js'] == (int)$r['visitas']) { $pts += 3; $motivos[] = 'não carregou a página de verdade (sem JavaScript)'; }
        if ($r['robo'] !== '' && !$google) { $pts += 4; $motivos[] = 'robô: ' . $r['robo']; }
        if ((int)$r['automacao'] > 0) { $pts += 4; $motivos[] = 'navegador controlado por robô'; }
        if ((int)$r['rapidas'] > 0 && (int)$r['rapidas'] >= ((int)$r['visitas'] - (int)$r['sem_js'])) { $pts += 2; $motivos[] = 'saiu em menos de 2 s'; }
        $comJs = (int)$r['visitas'] - (int)$r['sem_js'];
        if ($comJs > 0 && (int)$r['sem_interacao'] == $comJs) { $pts += 1; $motivos[] = 'nenhum toque, clique ou rolagem'; }
        $asn = hv_asn($ip);
        $dcHost = $host !== null && $host !== '' && preg_match(HV_PADRAO_DATACENTER, $host);
        $dcAsn = $asn['org'] !== '' && preg_match(HV_PADRAO_DATACENTER_ASN, $asn['org']);
        $dcLista = hv_na_lista($ip, 'datacenter');
        $vpn = hv_na_lista($ip, 'vpn') || ($host && preg_match('/vpn|proxy|tor-exit/i', $host));
        $dc = $dcHost || $dcAsn || $dcLista;
        if ($dc && !$google) { $pts += 5; $motivos[] = 'IP de servidor/datacenter' . ($asn['org'] !== '' ? ' (' . $asn['org'] . ')' : ''); }
        if ($vpn && !$google) { $pts += $dc ? 1 : 5; $motivos[] = 'IP de VPN/proxy conhecido'; }
        $paisGeo = hv_geo_dados($ip)['pais'];
        if (!$google && (int)$r['fuso_fora'] > 0 && in_array($paisGeo, ['BR', ''], true)) { $pts += 2; $motivos[] = 'fuso horário do aparelho é de outro país (possível VPN)'; }
        if (!$google && (int)$r['idioma_fora'] > 0 && (int)$r['idioma_fora'] == $comJs) { $pts += 1; $motivos[] = 'navegador em outro idioma'; }
        $fora = !$google && hv_fora_area($ip);
        if ($fora) { $pts += 1; $motivos[] = 'fora da área atendida (' . hv_geo($ip) . ')'; }
        if ((int)$r['contatos'] > 0) { $pts -= 4; $motivos[] = 'clicou em WhatsApp/ligar (provável cliente)'; }

        // IP compartilhado (operadora móvel / CGNAT): bloquear pode barrar clientes reais.
        $celular = str_contains((string)$r['dispositivos'], 'celular') || str_contains((string)$r['dispositivos'], 'tablet');
        $compartilhado = !$dc && !$google && (
            (int)$r['uas'] >= 3
            || ($celular && ($host === '' || ($host && preg_match('/mobile|movel|móvel|3g|4g|5g|lte|gprs|cgnat|wap|dynamic|dinamico|dyn\./i', $host))))
            || str_contains($ip, ':') && $celular
        );

        $nivel = $google ? 'google' : ($pts >= 5 ? 'alto' : ($pts >= 3 ? 'medio' : 'baixo'));
        $out[] = $r + [
            'host' => $host,
            'pontos' => $pts,
            'nivel' => $nivel,
            'motivos' => $motivos,
            'datacenter' => (bool)$dc,
            'vpn' => (bool)$vpn,
            'asn' => $asn,
            'cliques24' => $c24,
            'compartilhado' => $compartilhado,
            'fora_area' => $fora,
            'excluido' => isset($excl[$ip]),
        ];
    }
    $ordem = ['alto' => 0, 'medio' => 1, 'baixo' => 2, 'google' => 3];
    // Ainda não excluídos primeiro; os já excluídos no Google Ads ficam no fim da lista.
    usort($out, fn($a, $b) => [(int)$a['excluido'], $ordem[$a['nivel']], -$a['pontos'], -$a['cliques_ads'], -$a['ultima']]
                         <=> [(int)$b['excluido'], $ordem[$b['nivel']], -$b['pontos'], -$b['cliques_ads'], -$b['ultima']]);
    return $out;
}

function hv_limpar_antigos(): void
{
    $limite = time() - HV_RETENCAO_DIAS * 86400;
    hv_q('DELETE FROM visitas WHERE ts < ?', [$limite]);
    hv_q('DELETE FROM ip_info WHERE checado < ?', [time() - 30 * 86400]);
    hv_q('DELETE FROM tentativas WHERE ts < ?', [time() - 86400]);
}

function h($s): string
{
    return htmlspecialchars((string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function hv_data(int $ts): string
{
    return (new DateTime('@' . $ts))->setTimezone(new DateTimeZone(HV_TZ))->format('d/m H:i');
}

/* ---------- Localização do IP (base DB-IP Lite no próprio servidor; nenhum IP é enviado a terceiros) ---------- */

/** Pasta das bases (localização, dono do IP, faixas de datacenter/VPN), fora do public_html. */
function hv_bases_dir(): string
{
    $root = rtrim((string)($_SERVER['DOCUMENT_ROOT'] ?? ''), '/');
    return (getenv('HV_BASES_DIR') ?: '') ?: dirname($root !== '' ? $root : dirname(__DIR__)) . '/hidropr-geo';
}

function hv_geo_arquivo(): string
{
    return (getenv('HV_GEO_ARQUIVO') ?: '') ?: hv_bases_dir() . '/dbip-city-lite.mmdb';
}

/** Abre uma base .mmdb (null se não existir). */
function hv_mmdb(string $arquivo): ?object
{
    static $abertos = [], $autoload = false;
    if (array_key_exists($arquivo, $abertos)) return $abertos[$arquivo];
    if (!is_file($arquivo)) return $abertos[$arquivo] = null;
    if (!$autoload) {
        $autoload = true;
        spl_autoload_register(function (string $classe): void {
            if (str_starts_with($classe, 'MaxMind\\Db\\')) {
                $f = __DIR__ . '/vendor/' . str_replace('\\', '/', $classe) . '.php';
                if (is_file($f)) require $f;
            }
        });
    }
    try { return $abertos[$arquivo] = new MaxMind\Db\Reader($arquivo); }
    catch (Throwable $e) { error_log('Hidro PR base: ' . $e->getMessage()); return $abertos[$arquivo] = null; }
}

/** Dono do IP (base DB-IP ASN Lite): ['num' => 28359, 'org' => 'ZAAZ ...']. */
function hv_asn(string $ip): array
{
    static $cache = [];
    if (isset($cache[$ip])) return $cache[$ip];
    $l = hv_mmdb(hv_bases_dir() . '/dbip-asn-lite.mmdb');
    $d = null;
    if ($l) { try { $d = $l->get($ip); } catch (Throwable $e) { $d = null; } }
    return $cache[$ip] = [
        'num' => (int)($d['autonomous_system_number'] ?? 0),
        'org' => hv_cut((string)($d['autonomous_system_organization'] ?? ''), 120),
    ];
}

/**
 * Faixas de datacenter e de VPN (listas públicas X4BNet, MIT), gravadas pela publicação em
 * arquivos binários ordenados: cada registro = início + fim do intervalo (4 bytes cada no IPv4, 16 no IPv6).
 */
function hv_na_lista(string $ip, string $lista): bool
{
    static $cache = [];
    $chave = "$lista|$ip";
    if (isset($cache[$chave])) return $cache[$chave];
    $bin = @inet_pton($ip);
    if ($bin === false) return $cache[$chave] = false;
    $n = strlen($bin);
    $arq = hv_bases_dir() . "/faixas-$lista-" . ($n === 4 ? 'v4' : 'v6') . '.bin';
    $tam = @filesize($arq);
    if (!$tam || !($fh = @fopen($arq, 'rb'))) return $cache[$chave] = false;
    $reg = 2 * $n;
    $lo = 0; $hi = intdiv($tam, $reg) - 1; $achou = false;
    while ($lo <= $hi) {
        $mid = intdiv($lo + $hi, 2);
        fseek($fh, $mid * $reg);
        $r = fread($fh, $reg);
        if (strlen($r) !== $reg) break;
        $ini = substr($r, 0, $n); $fim = substr($r, $n);
        if (strcmp($bin, $ini) < 0) $hi = $mid - 1;
        elseif (strcmp($bin, $fim) > 0) $lo = $mid + 1;
        else { $achou = true; break; }
    }
    fclose($fh);
    return $cache[$chave] = $achou;
}

/** "Londrina, PR" (Brasil) ou "Cidade, País". Vazio se não houver base ou o IP não for encontrado. */
function hv_geo(string $ip): string
{
    return hv_geo_dados($ip)['texto'];
}

/** ['texto' => 'Londrina, PR', 'cidade' => 'Londrina', 'pais' => 'BR'] (vazios se desconhecido). */
function hv_geo_dados(string $ip): array
{
    static $leitor = false, $cache = [];
    $vazio = ['texto' => '', 'cidade' => '', 'pais' => ''];
    if (isset($cache[$ip])) return $cache[$ip];
    if ($leitor === false) $leitor = hv_mmdb(hv_geo_arquivo());
    if (!$leitor) return $cache[$ip] = $vazio;
    try { $d = $leitor->get($ip); } catch (Throwable $e) { $d = null; }
    if (!is_array($d)) return $cache[$ip] = $vazio;
    $nome = fn($x) => is_array($x['names'] ?? null) ? (string)($x['names']['pt-BR'] ?? $x['names']['en'] ?? reset($x['names'])) : '';
    $cidade = $nome($d['city'] ?? []);
    $estado = $nome($d['subdivisions'][0] ?? []);
    $paisIso = (string)($d['country']['iso_code'] ?? '');
    $partes = [];
    if ($cidade !== '') $partes[] = $cidade;
    if ($paisIso === 'BR') {
        $uf = HV_UF[hv_sem_acento($estado)] ?? $estado;
        if ($uf !== '') $partes[] = $uf;
        if (!$partes) $partes[] = 'Brasil';
    } else {
        $pais = $nome($d['country'] ?? []);
        if ($pais !== '' || $paisIso !== '') $partes[] = $pais !== '' ? $pais : $paisIso;
    }
    return $cache[$ip] = ['texto' => implode(', ', $partes), 'cidade' => $cidade, 'pais' => $paisIso];
}

/* ---------- Área atendida ---------- */

const HV_AREA_PADRAO = "Londrina\nCambé\nIbiporã\nRolândia\nArapongas\nJataizinho\nTamarana\nBela Vista do Paraíso\nSertanópolis";

function hv_area_texto(): string
{
    $v = hv_q("SELECT valor FROM ajustes WHERE chave='area_cidades'")->fetchColumn();
    return $v !== false ? (string)$v : HV_AREA_PADRAO;
}

/** Cidades atendidas, normalizadas (sem acento, minúsculas). */
function hv_area(): array
{
    static $a = null;
    if ($a === null) {
        $a = [];
        foreach (preg_split('/[\r\n,;]+/', hv_area_texto()) as $c) if (trim($c) !== '') $a[hv_sem_acento($c)] = true;
    }
    return $a;
}

/** true = localização conhecida e fora da área; false = dentro ou desconhecida. */
function hv_fora_area(string $ip): bool
{
    $g = hv_geo_dados($ip);
    if ($g['pais'] === '' || !hv_area()) return false;
    if ($g['pais'] !== 'BR') return true;
    if ($g['cidade'] === '') return false;
    return !isset(hv_area()[hv_sem_acento($g['cidade'])]);
}

function hv_sem_acento(string $s): string
{
    $t = @iconv('UTF-8', 'ASCII//TRANSLIT//IGNORE', $s);
    return strtolower(trim((string)($t !== false ? $t : $s)));
}

function hv_geo_disponivel(): bool
{
    return is_file(hv_geo_arquivo());
}

const HV_UF = [
    'acre' => 'AC', 'alagoas' => 'AL', 'amapa' => 'AP', 'amazonas' => 'AM', 'bahia' => 'BA', 'ceara' => 'CE',
    'distrito federal' => 'DF', 'federal district' => 'DF', 'espirito santo' => 'ES', 'goias' => 'GO', 'maranhao' => 'MA',
    'mato grosso' => 'MT', 'mato grosso do sul' => 'MS', 'minas gerais' => 'MG', 'para' => 'PA', 'paraiba' => 'PB',
    'parana' => 'PR', 'pernambuco' => 'PE', 'piaui' => 'PI', 'rio de janeiro' => 'RJ', 'rio grande do norte' => 'RN',
    'rio grande do sul' => 'RS', 'rondonia' => 'RO', 'roraima' => 'RR', 'santa catarina' => 'SC', 'sao paulo' => 'SP',
    'sergipe' => 'SE', 'tocantins' => 'TO',
];


/* ---------- Resumo e campanhas ---------- */

const HV_REDES = ['g' => 'Pesquisa Google', 's' => 'Parceiros de pesquisa', 'd' => 'Display', 'ytv' => 'YouTube', 'vp' => 'Parceiros de vídeo', 'x' => 'Performance Max'];

function hv_nome_rede(string $r): string
{
    return HV_REDES[$r] ?? ($r === '' ? '—' : $r);
}

/** IPs considerados suspeitos (nível alto/médio) na janela informada. */
function hv_ips_suspeitos(array $analise): array
{
    $s = [];
    foreach ($analise as $i) if (in_array($i['nivel'], ['alto', 'medio'], true)) $s[$i['ip']] = true;
    return $s;
}

/** Cliques do anúncio por dia (fuso de Londrina): [Y-m-d => [total, suspeitos, conversoes]]. */
function hv_cliques_por_dia(int $dias, array $susp): array
{
    $tz = new DateTimeZone(HV_TZ);
    $hoje = new DateTime('today', $tz);
    $out = [];
    for ($k = $dias - 1; $k >= 0; $k--) $out[(clone $hoje)->modify("-$k day")->format('Y-m-d')] = [0, 0, 0];
    $desde = (clone $hoje)->modify('-' . ($dias - 1) . ' day')->getTimestamp();
    $st = hv_q("SELECT ts, ip, (whatsapp+ligacao+formulario > 0) conv FROM visitas WHERE origem='google_ads' AND ts >= ?", [$desde]);
    while ($v = $st->fetch()) {
        $d = (new DateTime('@' . $v['ts']))->setTimezone($tz)->format('Y-m-d');
        if (!isset($out[$d])) continue;
        $out[$d][0]++;
        if (isset($susp[$v['ip']])) $out[$d][1]++;
        if ($v['conv']) $out[$d][2]++;
    }
    return $out;
}

/* ---------- Exclusão automática (script do Google Ads) ---------- */

const HV_LIMITE_IPS_CAMPANHA = 500;

function hv_ajuste(string $chave, ?string $padrao = null): ?string
{
    $v = hv_q('SELECT valor FROM ajustes WHERE chave=?', [$chave])->fetchColumn();
    return $v === false ? $padrao : (string)$v;
}

function hv_salvar_ajuste(string $chave, string $valor): void
{
    hv_q('INSERT OR REPLACE INTO ajustes (chave, valor) VALUES (?,?)', [$chave, $valor]);
}

/** Ajustes de estrutura do banco feitos depois da primeira versão. */
function hv_migrar(): void
{
    $cols = array_column(hv_q('PRAGMA table_info(excluidos)')->fetchAll(), 'name');
    if (!in_array('origem', $cols, true)) hv_q("ALTER TABLE excluidos ADD COLUMN origem TEXT NOT NULL DEFAULT 'manual'");
}

/**
 * IPs que o script deve excluir agora, do mais grave para o menos grave.
 * Regra: suspeita alta, clicou no anúncio nos últimos 7 dias, ainda não excluído, não é robô do Google.
 * IP compartilhado (celular/CGNAT) só entra em caso extremo: muitos cliques em 24 h, sem interação e sem contato.
 */
function hv_ips_para_excluir(): array
{
    $limiar = max(5, (int)hv_ajuste('auto_limiar_compartilhado', '20'));
    $lista = [];
    foreach (hv_analisar_ips(time() - 7 * 86400) as $i) {
        if ($i['nivel'] !== 'alto' || $i['excluido'] || (int)$i['cliques_ads'] < 1) continue;
        if ($i['compartilhado']) {
            $comJs = (int)$i['visitas'] - (int)$i['sem_js'];
            $semInteracao = $comJs === 0 || (int)$i['sem_interacao'] === $comJs;
            if (!((int)$i['cliques24'] >= $limiar && $semInteracao && (int)$i['contatos'] === 0)) continue;
        }
        $lista[] = $i;
    }
    usort($lista, fn($a, $b) => [-$a['pontos'], -$a['cliques_ads']] <=> [-$b['pontos'], -$b['cliques_ads']]);
    return array_column($lista, 'ip');
}
