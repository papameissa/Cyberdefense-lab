SHELL := /bin/bash
-include .env
export

LAB          := lab.clab.yml
CLAB         ?= containerlab
APP_IMG      := soc-portail:local
SURICATA_IMG := jasonish/suricata:7.0
COMPOSE      := $(shell docker compose version >/dev/null 2>&1 && echo "docker compose" || echo "docker-compose")
ELK          := $(COMPOSE) -f elk/docker-compose.yml --env-file .env

.PHONY: help env check-env bridge logs build deploy app ids status destroy \
        kali-connect kali-disconnect trafic attaque test-fw test-detection check \
        elk-up elk-down elk-reset kibana-setup rapport demo clean

help: ## Afficher cette aide
	@grep -E '^[a-z-]+:.*## ' Makefile | awk -F':.*## ' '{printf "  make %-16s %s\n", $$1, $$2}'

# ---------------------------------------------------------------- Preparation
env: ## Generer .env avec des mots de passe aleatoires
	@if [ -f .env ]; then echo ".env existe deja (supprime-le pour le regenerer)"; else \
	  { echo "ELK_VERSION=8.15.3"; \
	    echo "ELASTIC_PASSWORD=$$(openssl rand -hex 16)"; \
	    echo "KIBANA_PASSWORD=$$(openssl rand -hex 16)"; \
	    echo "FILEBEAT_PASSWORD=$$(openssl rand -hex 16)"; \
	    echo "KIBANA_ENCRYPTION_KEY=$$(openssl rand -hex 32)"; \
	    echo "PORTAL_USER=admin"; \
	    echo "PORTAL_PASSWORD=$$(openssl rand -hex 8)"; \
	    echo "FLASK_SECRET_KEY=$$(openssl rand -hex 32)"; } > .env; \
	  chmod 600 .env; \
	  echo ".env cree. Portail : admin / $$(grep '^PORTAL_PASSWORD=' .env | cut -d= -f2)"; fi

check-env:
	@[ -f .env ] || { echo "Lance d'abord : make env"; exit 1; }

bridge: ## Creer le segment "Internet" (pont Linux br-inet)
	@ip link show br-inet >/dev/null 2>&1 || sudo ip link add br-inet type bridge
	@sudo ip link set br-inet up
	@sudo iptables -C FORWARD -i br-inet -j ACCEPT 2>/dev/null || sudo iptables -I FORWARD -i br-inet -j ACCEPT
	@sudo iptables -C FORWARD -o br-inet -j ACCEPT 2>/dev/null || sudo iptables -I FORWARD -o br-inet -j ACCEPT

logs:
	@mkdir -p logs/app logs/suricata
	@chmod 777 logs/app logs/suricata

build: ## Construire l'image du portail
	docker build -t $(APP_IMG) app

# ---------------------------------------------------------------- Labo
deploy: check-env bridge logs build ## Demarrer le reseau, le portail et l'IDS
	$(CLAB) deploy -t $(LAB) --reconfigure
	@$(MAKE) --no-print-directory app ids
	@echo "Labo pret. Portail : http://172.16.50.10:8000 (depuis le labo)"

app: ## (Re)demarrer le portail dans la DMZ
	@docker rm -f soc-portail >/dev/null 2>&1 || true
	docker run -d --name soc-portail \
	  --network container:clab-soc-dmz \
	  -e PORTAL_USER -e PORTAL_PASSWORD -e FLASK_SECRET_KEY \
	  -e LOG_FILE=/var/log/app/app.json \
	  -v $(CURDIR)/logs/app:/var/log/app \
	  $(APP_IMG)

ids: ## (Re)demarrer Suricata sur l'interface Internet du pare-feu
	@docker rm -f soc-suricata >/dev/null 2>&1 || true
	docker run -d --name soc-suricata \
	  --network container:clab-soc-fw \
	  --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_NICE \
	  -v $(CURDIR)/config/suricata/local.rules:/etc/suricata/rules/local.rules:ro \
	  -v $(CURDIR)/logs/suricata:/var/log/suricata \
	  $(SURICATA_IMG) -i eth1 -k none -S /etc/suricata/rules/local.rules

status: ## Etat du labo
	@$(CLAB) inspect -t $(LAB) || true
	@docker ps --filter name=soc- --format 'table {{.Names}}\t{{.Status}}'

destroy: ## Arreter le labo (garde les journaux)
	@docker rm -f soc-portail soc-suricata >/dev/null 2>&1 || true
	$(CLAB) destroy -t $(LAB) --cleanup

kali-connect: ## Brancher le Kali sur "Internet" pour attaquer avec les vrais outils
	sudo ip addr replace 203.0.113.100/24 dev br-inet
	sudo ip route replace 172.16.50.0/24 via 203.0.113.1
	sudo ip route replace 192.168.10.0/24 via 203.0.113.1
	@echo "Kali = 203.0.113.100 | cible : http://172.16.50.10:8000"

kali-disconnect: ## Debrancher le Kali
	-sudo ip route del 172.16.50.0/24 via 203.0.113.1
	-sudo ip route del 192.168.10.0/24 via 203.0.113.1
	-sudo ip addr del 203.0.113.100/24 dev br-inet

# ---------------------------------------------------------------- Scenarios et tests
trafic: ## Trafic legitime d'un employe
	bash attacks/normal_traffic.sh

attaque: ## Scenario d'attaque depuis Internet
	bash attacks/run_attacks.sh

test-fw: ## Verifier la segmentation reseau
	bash tests/assert_firewall.sh

test-detection: ## Verifier que les attaques sont detectees
	bash tests/assert_detection.sh

check: ## Controle de conformite reseau (comme en CI)
	python3 tests/check_network.py

# ---------------------------------------------------------------- ELK
elk-up: check-env logs ## Demarrer Elasticsearch, Kibana et Filebeat
	@[ "$$(sysctl -n vm.max_map_count)" -ge 262144 ] || sudo sysctl -w vm.max_map_count=262144
	$(ELK) up -d
	@echo "Kibana demarre (1 a 3 min) : http://localhost:5601 | utilisateur elastic, mot de passe ELASTIC_PASSWORD dans .env"

elk-down: ## Arreter ELK (garde les donnees)
	$(ELK) down

elk-reset: ## Arreter ELK et effacer les donnees
	$(ELK) down -v

kibana-setup: ## Creer la vue de donnees et les regles d'alerte Kibana
	bash elk/kibana-setup.sh

rapport: ## Rapport d'incident a partir d'Elasticsearch
	python3 soc/detect.py --minutes 120

# ---------------------------------------------------------------- Raccourcis
demo: deploy test-fw trafic attaque test-detection ## Tout le scenario sans ELK

clean: ## Tout arreter et supprimer les journaux
	-$(MAKE) --no-print-directory destroy
	-$(MAKE) --no-print-directory elk-reset
	sudo rm -rf logs
