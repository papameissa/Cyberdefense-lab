#!/bin/sh
# Exemple volontairement NON conforme : prouve que le controle CI le detecte
iptables -F
iptables -P INPUT ACCEPT
iptables -P FORWARD ACCEPT
iptables -A FORWARD -p tcp --dport 22 -j ACCEPT
