#!/bin/sh
# Politique du pare-feu perimetrique (appliquee au demarrage par Containerlab)
#   eth1 = Internet   eth2 = DMZ   eth3 = reseau interne
set -e
APP=172.16.50.10
LAN=192.168.10.0/24

iptables -F
iptables -X

# Tout est interdit sauf ce qui est explicitement autorise
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

# --- Le pare-feu lui-meme ---
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -i eth3 -s $LAN -p icmp -j ACCEPT

# --- Trafic traversant ---
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -m conntrack --ctstate INVALID -j DROP

# Internet -> portail web (port 8000 uniquement)
iptables -A FORWARD -i eth1 -o eth2 -d $APP -p tcp --dport 8000 -m conntrack --ctstate NEW -j ACCEPT

# Employes -> portail web et ping vers la DMZ
iptables -A FORWARD -i eth3 -o eth2 -s $LAN -d $APP -p tcp --dport 8000 -m conntrack --ctstate NEW -j ACCEPT
iptables -A FORWARD -i eth3 -o eth2 -s $LAN -d $APP -p icmp -j ACCEPT

# Employes -> Internet (sortie)
iptables -A FORWARD -i eth3 -o eth1 -s $LAN -m conntrack --ctstate NEW -j ACCEPT

# Implicite (politique DROP) :
#   Internet -> reseau interne : bloque
#   DMZ -> reseau interne      : bloque (un serveur compromis ne peut pas rebondir)

echo "Pare-feu applique"
