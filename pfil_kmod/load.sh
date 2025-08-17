pfctl -F all
make
kldload ./icmp_block.ko
kldstat
