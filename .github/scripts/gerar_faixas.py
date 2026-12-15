"""Converte listas de faixas (CIDR, uma por linha) em arquivo binário ordenado para o painel.

Cada registro = início + fim do intervalo, em bytes (4+4 no IPv4, 16+16 no IPv6), ordenado e sem
sobreposição, para o PHP fazer busca binária direto no arquivo.
Uso: python3 gerar_faixas.py entrada.txt saida.bin
"""
import ipaddress
import sys

entrada, saida = sys.argv[1], sys.argv[2]
redes = []
with open(entrada, encoding="utf-8", errors="ignore") as f:
    for linha in f:
        linha = linha.split("#")[0].strip()
        if not linha:
            continue
        try:
            redes.append(ipaddress.ip_network(linha, strict=False))
        except ValueError:
            pass
if not redes:
    sys.exit("lista vazia")
versao = redes[0].version
redes = [r for r in redes if r.version == versao]
tam = 4 if versao == 4 else 16
with open(saida, "wb") as out:
    for r in ipaddress.collapse_addresses(redes):
        out.write(int(r.network_address).to_bytes(tam, "big") + int(r.broadcast_address).to_bytes(tam, "big"))
print(f"{saida}: {len(redes)} faixas de entrada")
