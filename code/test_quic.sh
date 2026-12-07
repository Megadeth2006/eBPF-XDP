#!/bin/bash
sudo ./quic_user xdp-host > quic.log 2>&1 &
sleep 1

sudo python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.200.1.1", 443))
s.settimeout(2.5)
while True:
    try:
        data, addr = s.recvfrom(2048)
        print(f"[SERVER UDP:443] Получен обычный пакет от {addr[0]}: {data}")
    except socket.timeout:
        break
' &
SRV_PID=$!
sleep 0.5

sudo ip netns exec xdp-ns python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.200.1.2", 0))
s.sendto(b"HELLO_NOT_QUIC", ("10.200.1.1", 443))
quic_pkt = b"\xc0\x00\x00\x00\x01" + b"\x00" * 50
for _ in range(5):
    s.sendto(quic_pkt, ("10.200.1.1", 443))
'

sudo ip netns exec xdp-ns ping -I 10.200.1.3 -c 2 10.200.1.1
wait $SRV_PID
sleep 1
sudo pkill -SIGINT -x quic_user
sleep 1
cat quic.log
