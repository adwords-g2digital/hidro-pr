<?php
/** Gráfico dos cliques do anúncio nos últimos 30 dias (incluído por index.php; usa $porDia). */
if (!isset($porDia) || !function_exists('h')) { http_response_code(404); exit; }
$W = 1000; $H = 210; $esq = 36; $dir = 8; $topo = 12; $base = 34;
$maximo = max(1, ...array_values(array_map(fn($d) => $d[0], $porDia)));
// Escala "redonda" para o eixo.
$passo = max(1, (int)ceil($maximo / 4));
$mag = 10 ** max(0, (int)floor(log10($passo)));
foreach ([1, 2, 5, 10] as $m) if ($m * $mag >= $passo) { $passo = $m * $mag; break; }
$teto = $passo * (int)ceil($maximo / $passo);
$n = count($porDia);
$larg = ($W - $esq - $dir) / $n;
$barra = max(4, $larg - 6);
$y = fn($v) => $topo + ($H - $topo - $base) * (1 - $v / $teto);
$totais = array_reduce($porDia, fn($c, $d) => [$c[0] + $d[0], $c[1] + $d[1], $c[2] + $d[2]], [0, 0, 0]);
?>
<section class="grafico" id="grafico">
  <div class="grafico-topo">
    <h2>Cliques do anúncio, últimos 30 dias</h2>
    <ul class="legenda">
      <li><i style="background:#257de0"></i>Cliques sem suspeita</li>
      <li><i style="background:#f47230"></i>Cliques suspeitos</li>
      <li><b class="ponto"></b>Conversões</li>
    </ul>
  </div>
  <svg viewBox="0 0 <?= $W ?> <?= $H ?>" role="img" aria-label="<?= h("Últimos 30 dias: {$totais[0]} cliques do anúncio, {$totais[1]} suspeitos, {$totais[2]} conversões") ?>">
    <?php for ($v = 0; $v <= $teto; $v += $passo): $yy = round($y($v), 1); ?>
      <line x1="<?= $esq ?>" x2="<?= $W - $dir ?>" y1="<?= $yy ?>" y2="<?= $yy ?>" class="grade<?= $v === 0 ? ' zero' : '' ?>"/>
      <text x="<?= $esq - 6 ?>" y="<?= $yy + 4 ?>" class="eixo" text-anchor="end"><?= $v ?></text>
    <?php endfor ?>
    <?php $i = 0; foreach ($porDia as $dia => [$tot, $sus, $conv]):
        $x = $esq + $i * $larg + ($larg - $barra) / 2;
        $ok = $tot - $sus;
        $dt = DateTime::createFromFormat('Y-m-d', $dia);
        $rotulo = $dt->format('d/m');
        $semana = ['dom', 'seg', 'ter', 'qua', 'qui', 'sex', 'sáb'][(int)$dt->format('w')];
        $dica = "$rotulo: $tot clique(s) do anúncio, $sus suspeito(s), $conv conversão(ões)"; ?>
      <g class="dia" tabindex="0" data-data="<?= h($semana . ', ' . $rotulo . ($i === $n - 1 ? ' (hoje)' : '')) ?>" data-total="<?= $tot ?>" data-susp="<?= $sus ?>" data-conv="<?= $conv ?>">
        <title><?= h($dica) ?></title>
        <rect x="<?= round($esq + $i * $larg, 1) ?>" y="<?= $topo ?>" width="<?= round($larg, 1) ?>" height="<?= $H - $topo - $base ?>" class="alvo"/>
        <?php if ($ok > 0 && $sus > 0): ?>
          <rect x="<?= round($x, 1) ?>" y="<?= round($y($ok), 1) ?>" width="<?= round($barra, 1) ?>" height="<?= round($y(0) - $y($ok), 1) ?>" fill="#257de0"/>
        <?php elseif ($ok > 0): $y1 = $y($ok); ?>
          <path d="<?= sprintf('M%.1f %.1f V%.1f a2 2 0 0 1 2 -2 H%.1f a2 2 0 0 1 2 2 V%.1f Z', $x, $y(0), $y1 + 2, $x + $barra - 2, $y(0)) ?>" fill="#257de0"/>
        <?php endif ?>
        <?php if ($sus > 0): $yb = $y($ok) - ($ok > 0 ? 2 : 0); $yt = $y($tot); ?>
          <path d="<?= sprintf('M%.1f %.1f V%.1f a2 2 0 0 1 2 -2 H%.1f a2 2 0 0 1 2 2 V%.1f Z', $x, $yb, min($yb, $yt + 2), $x + $barra - 2, $yb) ?>" fill="#f47230"/>
        <?php endif ?>
        <?php if ($conv > 0): ?>
          <circle cx="<?= round($x + $barra / 2, 1) ?>" cy="<?= round($y($tot) - 9, 1) ?>" r="4.5" class="conv"/>
        <?php endif ?>
        <?php if ($i % 5 === 0 || $i === $n - 1): ?>
          <text x="<?= round($x + $barra / 2, 1) ?>" y="<?= $H - $base + 18 ?>" class="eixo" text-anchor="middle"><?= $i === $n - 1 ? 'hoje' : $rotulo ?></text>
        <?php endif ?>
      </g>
    <?php $i++; endforeach ?>
  </svg>
  <div class="dica-grafico" id="dica-grafico" hidden></div>
  <p class="dica">Passe o mouse (ou toque) em um dia para ver os números. Um clique é "suspeito" quando o IP dele está com suspeita alta ou média.</p>
</section>
