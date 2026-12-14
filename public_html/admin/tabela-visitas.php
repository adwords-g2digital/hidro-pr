<?php
/** Tabela de visitas (incluída por index.php; $lista, $nomesOrigem e $url vêm de lá). */
if (!isset($lista) || !function_exists('hv_data')) { http_response_code(404); exit; }
?>
<div class="rolagem"><table>
  <thead><tr><th>Quando</th><th>IP</th><th>Localização</th><th>Origem</th><th>Dispositivo</th><th>Tempo</th><th>Interações</th><th>Rolagem</th><th>Contato</th><th>Campanha / palavra / rede</th><th>Observações</th></tr></thead>
  <tbody>
  <?php foreach ($lista as $v):
      $obs = [];
      if ($v['robo'] !== '') $obs[] = $v['robo'] === 'google' ? 'robô do Google' : 'robô: ' . $v['robo'];
      if (!$v['js']) $obs[] = 'não carregou a página';
      if ($v['automacao']) $obs[] = 'navegador automatizado';
      if ($v['js'] && $v['duracao_ms'] < 2000) $obs[] = 'menos de 2 s';
      if (isset($susp[$v['ip']])) $obs[] = 'IP suspeito';
      if (hv_fora_area($v['ip'])) $obs[] = 'fora da área';
      if ($v['fuso'] !== '' && !str_starts_with($v['fuso'], 'America/')) $obs[] = 'fuso ' . $v['fuso'];
      $contato = array_filter(['WhatsApp' => $v['whatsapp'], 'Ligou' => $v['ligacao'], 'Formulário' => $v['formulario']]); ?>
    <tr class="<?= $contato ? 'conversao' : ($obs ? 'suspeita' : '') ?>">
      <td class="peq"><?= hv_data((int)$v['ts']) ?></td>
      <td><a href="<?= h($url(['ip' => $v['ip']])) ?>"><?= h($v['ip']) ?></a></td>
      <td class="peq"><?= h(hv_geo($v['ip'])) ?: '—' ?></td>
      <td><?= h($nomesOrigem[$v['origem']] ?? $v['origem']) ?><?php if ($v['origem'] !== 'google_ads' && $v['clique_id'] !== ''): ?><br><small><?= h($v['clique_id']) ?></small><?php endif ?></td>
      <td class="peq" title="<?= h($v['ua']) ?>"><?= h($v['dispositivo']) ?><br><small><?= h($v['sistema']) ?></small></td>
      <td><?= $v['js'] ? number_format((float)$v['duracao_ms'] / 1000, 1, ',', '') . ' s' : '—' ?></td>
      <td><?= $v['js'] ? (int)$v['interacoes'] : '—' ?></td>
      <td><?= $v['js'] ? (int)$v['rolagem'] . '%' : '—' ?></td>
      <td class="bom-txt"><?= h(implode(', ', array_keys($contato))) ?></td>
      <td class="peq"><?= h(implode(' / ', array_filter([$v['campanha'], $v['palavra'], $v['rede'] !== '' ? hv_nome_rede($v['rede']) : '']))) ?></td>
      <td class="peq"><?= h(implode('; ', $obs)) ?></td>
    </tr>
  <?php endforeach ?>
  <?php if (!$lista): ?><tr><td colspan="11">Nenhuma visita no período.</td></tr><?php endif ?>
  </tbody>
</table></div>
