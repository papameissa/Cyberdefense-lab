#!/bin/sh
# Perimeter firewall policy, applied by Containerlab at startup
#   eth1 = Internet   eth2 = DMZ   eth3 = internal network
set -e
APP=172.16.50.10
LAN=192.168.10.0/24

iptables -F
iptables -X

# Default deny: only explicitly allowed flows pass
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

# --- Firewall host ---
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -i eth3 -s $LAN -p icmp -j ACCEPT

# --- Forwarded traffic ---
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -m conntrack --ctstate INVALID -j DROP

# Internet -> portal (port 8000 only)
iptables -A FORWARD -i eth1 -o eth2 -d $APP -p tcp --dport 8000 -m conntrack --ctstate NEW -j ACCEPT

# Employees -> portal and ICMP to the DMZ
iptables -A FORWARD -i eth3 -o eth2 -s $LAN -d $APP -p tcp --dport 8000 -m conntrack --ctstate NEW -j ACCEPT
iptables -A FORWARD -i eth3 -o eth2 -s $LAN -d $APP -p icmp -j ACCEPT

# Employees -> Internet (egress)
iptables -A FORWARD -i eth3 -o eth1 -s $LAN -m conntrack --ctstate NEW -j ACCEPT

# Dropped by the default policy, among others:
#   Internet -> internal network
#   DMZ -> internal network (no pivoting from a compromised server)

echo "Pare-feu applique"
