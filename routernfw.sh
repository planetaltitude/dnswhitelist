# add stubby config
# sudo apt-get install stubby
sudo iptables -A WHITELIST -s 10.0.0.0/24 -d 10.0.0.1 -p udp --dport 5353 -j ACCEPT
sudo iptables -A WHITELIST -d 10.0.0.0/24 -s 10.0.0.1 -p udp --sport 5353 -j ACCEPT
sudo iptables -t nat -A PREROUTING -i wg0 -p udp --dport 53 -j REDIRECT --to-port 5353
