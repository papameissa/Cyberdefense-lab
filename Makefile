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

help: ## Show this help
	@grep -E '^[a-z-]+:.*## ' Makefile | awk -F':.*## ' '{printf "  make %-16s %s\n", $$1, $$2}'

# ---------------------------------------------------------------- Setup
env: ## Generate .env with random passwords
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

bridge: ## Create the "Internet" segment (br-inet Linux bridge)
	@ip link show br-inet >/dev/null 2>&1 || sudo ip link add br-inet type bridge
	@sudo ip link set br-inet up
	@sudo iptables -C FORWARD -i br-inet -j ACCEPT 2>/dev/null || sudo iptables -I FORWARD -i br-inet -j ACCEPT
	@sudo iptables -C FORWARD -o br-inet -j ACCEPT 2>/dev/null || sudo iptables -I FORWARD -o br-inet -j ACCEPT

logs:
	@mkdir -p logs/app logs/suricata
	@chmod 777 logs/app logs/suricata 2>/dev/null || true

build: ## Build the portal image
	docker build -t $(APP_IMG) app

# ---------------------------------------------------------------- Lab
deploy: check-env bridge logs build ## Start the network, the portal and the IDS
	$(CLAB) deploy -t $(LAB) --reconfigure
	@$(MAKE) --no-print-directory app ids
	@echo "Labo pret. Portail : http://172.16.50.10:8000 (depuis le labo)"

app: ## (Re)start the portal in the DMZ
	@docker rm -f soc-portail >/dev/null 2>&1 || true
	docker run -d --name soc-portail \
	  --network container:clab-soc-dmz \
	  -e PORTAL_USER -e PORTAL_PASSWORD -e FLASK_SECRET_KEY \
	  -e LOG_FILE=/var/log/app/app.json \
	  -v $(CURDIR)/logs/app:/var/log/app \
	  $(APP_IMG)

ids: ## (Re)start Suricata on the firewall's Internet interface
	@docker rm -f soc-suricata >/dev/null 2>&1 || true
	docker run -d --name soc-suricata \
	  --network container:clab-soc-fw \
	  --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_NICE \
	  -v $(CURDIR)/config/suricata/local.rules:/rules/local.rules:ro \
	  -v $(CURDIR)/logs/suricata:/var/log/suricata \
	  $(SURICATA_IMG) -i eth1 -k none -S /rules/local.rules

status: ## Show lab status
	@$(CLAB) inspect -t $(LAB) || true
	@docker ps --filter name=soc- --format 'table {{.Names}}\t{{.Status}}'

destroy: ## Stop the lab (logs are kept)
	@docker rm -f soc-portail soc-suricata >/dev/null 2>&1 || true
	$(CLAB) destroy -t $(LAB) --cleanup

kali-connect: ## Attach the Kali host to the "Internet" segment
	sudo ip addr replace 203.0.113.100/24 dev br-inet
	sudo ip route replace 172.16.50.0/24 via 203.0.113.1
	sudo ip route replace 192.168.10.0/24 via 203.0.113.1
	@echo "Kali = 203.0.113.100 | cible : http://172.16.50.10:8000"

kali-disconnect: ## Detach the Kali host
	-sudo ip route del 172.16.50.0/24 via 203.0.113.1
	-sudo ip route del 192.168.10.0/24 via 203.0.113.1
	-sudo ip addr del 203.0.113.100/24 dev br-inet

# ---------------------------------------------------------------- Scenarios and tests
trafic: ## Generate legitimate employee traffic
	bash attacks/normal_traffic.sh

attaque: ## Run the attack scenario from the Internet
	bash attacks/run_attacks.sh

test-fw: ## Check network segmentation
	bash tests/assert_firewall.sh

test-detection: ## Check that every attack is detected
	bash tests/assert_detection.sh

check: ## Run the network compliance checks (same as CI)
	python3 tests/check_network.py

# ---------------------------------------------------------------- ELK
elk-up: check-env logs ## Start Elasticsearch, Kibana and Filebeat
	@[ "$$(sysctl -n vm.max_map_count)" -ge 262144 ] || sudo sysctl -w vm.max_map_count=262144
	$(ELK) up -d
	@echo "Kibana demarre (1 a 3 min) : http://localhost:5601 | utilisateur elastic, mot de passe ELASTIC_PASSWORD dans .env"

elk-down: ## Stop ELK (data is kept)
	$(ELK) down

elk-reset: ## Stop ELK and delete its data
	$(ELK) down -v

kibana-setup: ## Create the Kibana data view and alert rules
	bash elk/kibana-setup.sh

rapport: ## Generate an incident report from Elasticsearch
	python3 soc/detect.py --minutes 120

# ---------------------------------------------------------------- Shortcuts
demo: deploy test-fw trafic attaque test-detection ## Run the full scenario without ELK

clean: ## Stop everything and delete the logs
	-$(MAKE) --no-print-directory destroy
	-$(MAKE) --no-print-directory elk-reset
	sudo rm -rf logs
