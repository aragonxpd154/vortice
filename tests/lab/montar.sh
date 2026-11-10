#!/usr/bin/env bash
# Laboratório de loops do Vórtice com network namespaces do Linux.
# Liga a interface "vortice0" do seu PC a um switch virtual e monta o cenário pedido.
#
#   sudo tests/lab/montar.sh <cenário>      cenários abaixo
#   sudo tests/lab/montar.sh desmontar
#
#   limpo          switch com 2 equipamentos conversando, sem loop
#   l1-local       o cabo do notebook está em loopback (fibra em "U" / plugue de loop)
#   l1-remoto      a porta Gi1/0/5 do switch vai para um rádio em loop remoto
#   l2             cabo ligando as portas Gi1/0/5 e Gi1/0/6 do mesmo switch (tempestade)
#   naogerenciado  switch gerenciado (com STP) ligado por 2 cabos a um switch não gerenciado
#   vlan           porta tronco (VLANs 100 e 400) e um cabo unindo uma porta da 100 a uma da 400
#   multicast      encoder com TS, dois queriers IGMP (v2 e v3) e switch sem IGMP snooping
#   tc-multicast   mudança de topologia STP a cada 12 s e o TS falhando logo depois (o caso SFN)
#
# O switch simulado responde SNMP (comunidade public) em 192.168.77.2 e anuncia LLDP.
# Os loops são limitados a ~1 Mbit/s por porta (tbf) para não travar o PC.
set -euo pipefail
AQUI="$(cd "$(dirname "$0")" && pwd)"
NS="vsw vh1 vh2 vh3 vrad vswg vref"
PIDS=/run/vortice-lab.pids

desmontar() {
  if [[ -f "$PIDS" ]]; then xargs -r kill 2>/dev/null < "$PIDS" || true; rm -f "$PIDS"; fi
  for ns in $NS; do ip netns del "$ns" 2>/dev/null || true; done
  ip link del vortice0 2>/dev/null || true
  sleep 0.3
}

porta() {  # porta <ns-switch> <bridge> <nome-porta> <ns-destino|raiz> <nome-destino> <mac-destino>
  local ns=$1 br=$2 p=$3 dns=$4 dif=$5 mac=$6
  if [[ "$dns" == "raiz" ]]; then
    ip link add "$dif" type veth peer name "$p" netns "$ns"
    ip link set "$dif" address "$mac" up
  else
    ip netns list | grep -qw "$dns" || ip netns add "$dns"
    ip link add "$p" netns "$ns" type veth peer name "$dif" netns "$dns"
    ip netns exec "$dns" ip link set "$dif" address "$mac" up
    ip netns exec "$dns" ip link set lo up
  fi
  ip netns exec "$ns" ip link set "$p" master "$br" up
}

switch() {  # switch <ns> <bridge> [opções do bridge]
  local ns=$1 br=$2; shift 2
  ip netns add "$ns"
  ip netns exec "$ns" ip link set lo up
  ip netns exec "$ns" ip link add "$br" type bridge mcast_snooping 0 "$@"
  ip netns exec "$ns" ip link set "$br" up
}

limitar() {  # limitar <ns> <porta> — segura a tempestade em ~1 Mbit/s
  ip netns exec "$1" tc qdisc add dev "$2" root tbf rate 1mbit burst 16kbit latency 20ms
}

refletor() {  # refletor <ns> <if> — devolve tudo o que chega (loopback físico)
  ip netns exec "$1" tc qdisc add dev "$2" ingress
  ip netns exec "$1" tc filter add dev "$2" parent ffff: protocol all u32 match u32 0 0 \
    action mirred egress redirect dev "$2"
}

hosts() {  # equipamentos falantes em gi2 e gi3
  porta vsw br0 gi2 vh1 eth0 a0:69:86:06:b0:10
  porta vsw br0 gi3 vh2 eth0 00:90:b9:12:34:56
  ip netns exec vh1 ip addr add 192.168.77.21/24 dev eth0
  ip netns exec vh2 ip addr add 192.168.77.22/24 dev eth0
  ip netns exec vh1 python3 "$AQUI/hosts.py" eth0 192.168.77.21 --multicast 239.10.4.1 >/dev/null 2>&1 & echo $! >> "$PIDS"
  ip netns exec vh2 python3 "$AQUI/hosts.py" eth0 192.168.77.22 >/dev/null 2>&1 & echo $! >> "$PIDS"
}

notebook() {  # vortice0 = a interface do notebook, ligada em gi1
  porta vsw br0 gi1 raiz vortice0 00:e0:4c:0a:3e:90
  ip addr add 192.168.77.10/24 dev vortice0
}

gerencia() {  # IP de gerência + agente SNMP/LLDP do switch
  ip netns exec vsw ip addr add 192.168.77.2/24 dev br0
  ip netns exec vsw python3 "$AQUI/switch_sim.py" --bridge br0 --nome SW-LAB-BTS --ip 192.168.77.2 "$@" \
    >/dev/null 2>&1 & echo $! >> "$PIDS"
}

CEN="${1:-}"
case "$CEN" in
  desmontar) desmontar; echo "laboratório removido"; exit 0 ;;
  limpo|l1-local|l1-remoto|l2|naogerenciado|vlan|multicast|tc-multicast) ;;
  *) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
desmontar

PORTAS=(--porta gi1=Gi1/0/1:NOTEBOOK --porta gi2=Gi1/0/2:ENCODER-WELLAV --porta gi3=Gi1/0/3:TX-PRINCIPAL)

case "$CEN" in
  limpo)
    switch vsw br0 stp_state 0
    notebook; hosts; gerencia "${PORTAS[@]}"
    ;;
  l1-local)
    ip netns add vref
    ip link add vortice0 type veth peer name eth0 netns vref
    ip link set vortice0 address 00:e0:4c:0a:3e:90 up
    ip netns exec vref ip link set eth0 up
    refletor vref eth0
    ;;
  l1-remoto)
    switch vsw br0 stp_state 0
    notebook; hosts
    porta vsw br0 gi5 vrad eth0 00:11:22:33:44:55
    refletor vrad eth0
    limitar vsw gi5
    gerencia "${PORTAS[@]}" --porta gi5=Gi1/0/5:RADIO-STM1-MORRO-DO-CEU
    ;;
  l2)
    switch vsw br0 stp_state 0
    notebook; hosts
    ip netns exec vsw ip link add gi5 type veth peer name gi6
    ip netns exec vsw ip link set gi5 master br0 up
    ip netns exec vsw ip link set gi6 master br0 up
    limitar vsw gi5; limitar vsw gi6
    gerencia "${PORTAS[@]}" --porta gi5=Gi1/0/5:PATCH-RACK-A --porta gi6=Gi1/0/6:PATCH-RACK-B
    ;;
  naogerenciado)
    # br0 = switch não gerenciado (sem STP, repassa BPDU e LLDP); vswg = switch gerenciado com STP
    switch vsw br0 stp_state 0 group_fwd_mask 0x4000
    notebook; hosts
    switch vswg br1 stp_state 1 forward_delay 400 hello_time 100
    ip link add g1 netns vswg type veth peer name gi5 netns vsw
    ip link add g2 netns vswg type veth peer name gi6 netns vsw
    for p in g1 g2; do ip netns exec vswg ip link set "$p" master br1 up; done
    for p in gi5 gi6; do ip netns exec vsw ip link set "$p" master br0 up; done
    ip netns exec vswg ip addr add 192.168.77.3/24 dev br1
    ip netns exec vswg python3 "$AQUI/switch_sim.py" --bridge br1 --nome SW-GERENCIADO-SERRA --ip 192.168.77.3 \
      --sem-snmp --porta g1=Te1/0/1:UPLINK-1 --porta g2=Te1/0/2:UPLINK-2 >/dev/null 2>&1 & echo $! >> "$PIDS"
    ;;
  vlan)
    # duas bridges = VLAN 100 e VLAN 400; tronco.py faz a porta tronco 802.1Q do notebook
    switch vsw br100 stp_state 0
    ip netns exec vsw ip link add br400 type bridge mcast_snooping 0 stp_state 0
    ip netns exec vsw ip link set br400 up
    ip link add vortice0 type veth peer name gi1 netns vsw
    ip link set vortice0 address 00:e0:4c:0a:3e:90 up
    ip netns exec vsw ip link set gi1 up
    for v in 100 400; do
      ip netns exec vsw ip link add "t$v" type veth peer name "t${v}x"
      ip netns exec vsw ip link set "t$v" master "br$v" up
      ip netns exec vsw ip link set "t${v}x" up
    done
    porta vsw br100 gi2 vh1 eth0 a0:69:86:06:b0:10
    porta vsw br400 gi3 vh2 eth0 00:90:b9:12:34:56
    ip netns exec vsw ip link add gi5 type veth peer name gi6        # o cabo "errado"
    ip netns exec vsw ip link set gi5 master br100 up
    ip netns exec vsw ip link set gi6 master br400 up
    ip netns exec vsw python3 "$AQUI/tronco.py" gi1 100=t100x 400=t400x >/dev/null 2>&1 & echo $! >> "$PIDS"
    ip netns exec vh1 ip addr add 192.168.100.21/24 dev eth0
    ip netns exec vh2 ip addr add 192.168.40.22/24 dev eth0
    ip netns exec vh1 python3 "$AQUI/hosts.py" eth0 192.168.100.21 >/dev/null 2>&1 & echo $! >> "$PIDS"
    ip netns exec vh2 python3 "$AQUI/hosts.py" eth0 192.168.40.22 >/dev/null 2>&1 & echo $! >> "$PIDS"
    ;;
  multicast)
    switch vsw br0 stp_state 0
    notebook
    porta vsw br0 gi2 vh1 eth0 a0:69:86:06:b0:10
    porta vsw br0 gi3 vh2 eth0 00:90:b9:12:34:56
    porta vsw br0 gi4 vh3 eth0 f8:b1:56:0a:0b:0c
    ip netns exec vh1 python3 "$AQUI/hosts.py" eth0 192.168.77.21 --multicast 239.10.4.1 --join 239.10.4.1 \
      >/dev/null 2>&1 & echo $! >> "$PIDS"
    ip netns exec vh2 python3 "$AQUI/hosts.py" eth0 192.168.77.22 --querier v2 >/dev/null 2>&1 & echo $! >> "$PIDS"
    ip netns exec vh3 python3 "$AQUI/hosts.py" eth0 192.168.77.23 --querier v3 --join 239.10.9.9 --join-versao 3 \
      >/dev/null 2>&1 & echo $! >> "$PIDS"
    gerencia "${PORTAS[@]}" --porta gi4=Gi1/0/4:SW-DISTRIBUICAO
    ;;
  tc-multicast)
    switch vsw br0 stp_state 0
    notebook
    porta vsw br0 gi2 vh1 eth0 a0:69:86:06:b0:10
    porta vsw br0 gi3 vh2 eth0 f8:b1:56:0a:0b:0c
    ip netns exec vh1 python3 "$AQUI/hosts.py" eth0 192.168.77.21 --multicast 239.10.4.1 --rtp --falha-a-cada 12 \
      >/dev/null 2>&1 & echo $! >> "$PIDS"
    ip netns exec vh2 python3 "$AQUI/hosts.py" eth0 192.168.77.22 --querier v2 --tc-a-cada 12 >/dev/null 2>&1 & echo $! >> "$PIDS"
    gerencia "${PORTAS[@]}"
    ;;
esac

sleep 1
echo "laboratório \"$CEN\" pronto — rode, por exemplo:"
case "$CEN" in
  vlan) echo "  sudo ./vortice.sh -i vortice0 --vlan 100,400" ;;
  l1-local) echo "  sudo ./vortice.sh -i vortice0" ;;
  naogerenciado) echo "  sudo ./vortice.sh -i vortice0 -t 25" ;;
  multicast|tc-multicast) echo "  sudo ./vortice.sh -i vortice0 -t 30" ;;
  *) echo "  sudo ./vortice.sh -i vortice0 --snmp 192.168.77.2" ;;
esac
echo "e para desfazer:  sudo tests/lab/montar.sh desmontar"
