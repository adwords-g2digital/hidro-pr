<?php
/** Modelo do script do Google Ads (incluído por index.php, que preenche o endereço e o código secreto). */
if (!function_exists('h')) { http_response_code(404); exit; }
return <<<'JS'
/**
 * Hidro PR — exclusão automática de IPs suspeitos.
 * Onde colar: Google Ads › Ferramentas › Ações em massa › Scripts › (+) Novo script.
 * Agendar: a cada hora. Na primeira vez, use "Visualizar" (não altera nada) e confira o registro.
 *
 * O que faz: busca no painel os IPs de suspeita alta ainda não excluídos, adiciona às
 * exclusões de IP de cada campanha de Pesquisa ativa (limite de 500 por campanha; quando
 * enche, libera os IPs excluídos automaticamente há mais tempo) e avisa o painel.
 */
var PAINEL = '{{PAINEL}}';
var TOKEN = '{{TOKEN}}';
var LIMITE = 500;

function main() {
  var visualizar = AdsApp.getExecutionInfo().isPreview();
  var dados = chamarPainel({acao: 'lista'});
  if (dados.pausado) { Logger.log('Exclusão automática pausada no painel.'); return; }
  var limite = dados.limite || LIMITE;
  var cliente = AdsApp.currentAccount().getCustomerId().replace(/-/g, '');

  var campanhas = {};
  var it = AdsApp.search(
    "SELECT campaign.id, campaign.name FROM campaign " +
    "WHERE campaign.status = 'ENABLED' AND campaign.advertising_channel_type = 'SEARCH'");
  while (it.hasNext()) {
    var c = it.next().campaign;
    campanhas[c.id] = {nome: c.name, ips: {}};
  }

  var ex = AdsApp.search(
    "SELECT campaign.id, campaign_criterion.resource_name, campaign_criterion.ip_block.ip_address " +
    "FROM campaign_criterion WHERE campaign_criterion.type = 'IP_BLOCK' " +
    "AND campaign_criterion.negative = TRUE AND campaign.status = 'ENABLED'");
  while (ex.hasNext()) {
    var e = ex.next();
    var camp = campanhas[e.campaign.id];
    if (camp && e.campaignCriterion.ipBlock) camp.ips[e.campaignCriterion.ipBlock.ipAddress] = e.campaignCriterion.resourceName;
  }

  var adicionados = {}, removidos = {}, existentes = {}, erros = [];
  Object.keys(campanhas).forEach(function (id) {
    var camp = campanhas[id];
    var novos = [];
    dados.ips.forEach(function (ip) { if (camp.ips[ip]) existentes[ip] = 1; else novos.push(ip); });
    if (!novos.length) return;

    var ops = [], info = [];
    var ocupados = Object.keys(camp.ips).length;
    var falta = ocupados + novos.length - limite;
    if (falta > 0) {
      var liberar = dados.antigos.filter(function (ip) { return camp.ips[ip] && dados.ips.indexOf(ip) < 0; }).slice(0, falta);
      liberar.forEach(function (ip) {
        ops.push({campaignCriterionOperation: {remove: camp.ips[ip]}});
        info.push({tipo: 'remover', ip: ip});
      });
      novos = novos.slice(0, Math.max(0, limite - ocupados + liberar.length));
    }
    novos.forEach(function (ip) {
      ops.push({campaignCriterionOperation: {create: {
        campaign: 'customers/' + cliente + '/campaigns/' + id,
        negative: true,
        ipBlock: {ipAddress: ip}
      }}});
      info.push({tipo: 'adicionar', ip: ip});
    });
    if (!ops.length) return;

    var resultados = AdsApp.mutateAll(ops, {partialFailure: true});
    resultados.forEach(function (r, i) {
      if (r.isSuccessful()) {
        if (info[i].tipo === 'adicionar') adicionados[info[i].ip] = 1; else removidos[info[i].ip] = 1;
      } else {
        erros.push(camp.nome + ' ' + info[i].tipo + ' ' + info[i].ip + ': ' + r.getErrorMessages().join('; '));
      }
    });
  });

  var resumo = Object.keys(campanhas).length + ' campanha(s); ' + erros.length + ' erro(s)' + (erros.length ? ' - ' + erros[0] : '');
  Logger.log('IPs para excluir vindos do painel: ' + dados.ips.length);
  Logger.log('Adicionados: ' + Object.keys(adicionados).join(', '));
  Logger.log('Liberados (mais antigos): ' + Object.keys(removidos).join(', '));
  erros.forEach(function (e) { Logger.log('ERRO: ' + e); });

  if (visualizar) {
    Logger.log('Modo Visualizar: nada foi alterado e o painel não foi avisado.');
    return;
  }
  chamarPainel({
    acao: 'confirmar',
    adicionados: JSON.stringify(Object.keys(adicionados)),
    removidos: JSON.stringify(Object.keys(removidos)),
    existentes: JSON.stringify(Object.keys(existentes)),
    resumo: resumo
  });
}

function chamarPainel(campos) {
  campos.token = TOKEN;
  var r = UrlFetchApp.fetch(PAINEL, {method: 'post', payload: campos, muteHttpExceptions: true});
  if (r.getResponseCode() !== 200) {
    throw new Error('O painel respondeu ' + r.getResponseCode() + ': ' + r.getContentText().slice(0, 200));
  }
  return JSON.parse(r.getContentText());
}
JS;
