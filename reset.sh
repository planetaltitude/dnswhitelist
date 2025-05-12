nmcli dev set wlo1 managed no
ip link set wlo1 down
ip addr flush dev wlo1
ip link set wlo1 up
