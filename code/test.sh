clang -O2 -target bpf -I/usr/include/$(gcc -print-multiarch) -c rps.bpf.c -o rps.bpf.o

llvm-readelf -r rps.bpf.o
llvm-objcopy --dump-section xdp=block_ip.bpf.bin block_ip.bpf.o

sudo ip netns exec xdp-ns ping -I 10.200.1.3 -c 3 10.200.1.1

llvm-objdump --disassemble rps.bpf.o


gcc -O2 load_rps.c -o load_rps
sudo ./load_rps rps.bpf.o xdp-host &

sudo ip netns exec xdp-ns ping -I 10.200.1.2 -f -c 10000 10.200.1.1

sudo ip netns exec xdp-ns ping -I 10.200.1.3 -f -c 10000 10.200.1.1

sudo pkill -9 load_rps  
sudo pkill -9 rps_user


clang -O2 -g -target bpf -I/usr/include/$(gcc -print-multiarch) -c quic_blocker.bpf.c -o quic_blocker.bpf.o
gcc -O2 quic_user.c -o quic_user -lbpf
sudo bash test_quic.sh
clang -O2 -g -target bpf -I/usr/include/$(gcc -print-multiarch) -c rps_libbpf.bpf.c -o rps_libbpf.bpf.o
gcc -O2 rps_user.c -o rps_user -lbpf
sudo ./rps_user xdp-host &
sudo ip netns exec xdp-ns ping -I 10.200.1.2 -f -c 10000 10.200.1.1
