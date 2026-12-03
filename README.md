# CyberDefense Lab : réseau, DevSecOps, IDS et ELK

![DevSecOps](https://github.com/papameissa/cyberdefense-lab/actions/workflows/devsecops.yml/badge.svg)

Un environnement d'entreprise complet, qui tourne sur **un PC Kali de 4 Go de RAM** :

- **Réseau** : un segment Internet, un pare-feu périmétrique, une DMZ et un LAN interne routé en OSPF authentifié.
- **DevSecOps** : un portail web dont chaque modification passe par 7 contrôles de sécurité automatiques.
- **Cybersécurité** : un IDS Suricata avec des règles maison, un scénario d'attaque réaliste et des tests de segmentation.
- **SOC avec ELK** : les journaux réseau et applicatifs sont centralisés dans Elasticsearch, avec des règles d'alerte Kibana et un rapport d'incident généré automatiquement.

---

## Architecture

```mermaid
graph LR
  subgraph Internet["Internet 203.0.113.0/24"]
    att["Attaquant<br/>203.0.113.66"]
    kali["Kali (outils réels)<br/>203.0.113.100"]
  end
  att --- fw
  kali --- fw
  fw["Pare-feu iptables<br/>+ IDS Suricata"] ---|DMZ 172.16.50.0/24| app["Portail web<br/>172.16.50.10:8000"]
  fw ---|10.0.30.0/30| core(("Core<br/>FRR"))
  core ---|OSPF MD5<br/>10.0.12.0/30| access(("Access<br/>FRR"))
  access ---|LAN 192.168.10.0/24| pc1["Poste employé<br/>192.168.10.10"]
  fw -. eve.json .-> elk[("Elasticsearch<br/>Kibana")]
  app -. journaux ECS .-> elk
```

| Flux | Politique |
|---|---|
| Internet → portail (8000) | ✅ autorisé |
| Internet → tout le reste (DMZ, LAN) | ❌ bloqué |
| LAN → portail et ping DMZ | ✅ autorisé |
| LAN → Internet | ✅ autorisé (sortie) |
| DMZ → LAN | ❌ bloqué (un serveur compromis ne peut pas rebondir) |

## Pipeline DevSecOps (GitHub Actions)

```mermaid
graph LR
  A[git push] --> B[1. Gitleaks<br/>secrets]
  A --> C[2. Bandit + pytest<br/>code]
  A --> D[3. pip-audit<br/>dépendances]
  A --> E[4. Politique réseau<br/>+ Trivy config]
  B & C & D --> F[5. Build + Trivy image<br/>+ SBOM]
  F --> G[6. OWASP ZAP<br/>test dynamique]
  F & E --> H[7. Labo complet<br/>attaques + détection]
```

| Étape | Outil | Bloque le pipeline si… |
|---|---|---|
| Secrets | Gitleaks | un mot de passe ou une clé apparaît dans l'historique Git |
| Code (SAST) | Bandit, pytest | une faille de sévérité moyenne ou plus, ou un test échoue |
| Dépendances (SCA) | pip-audit | une dépendance a une CVE connue |
| Réseau et IaC | script maison, Trivy config, yamllint | OSPF sans authentification, LAN non passif, pare-feu trop permissif, Dockerfile dangereux |
| Image | Trivy | une vulnérabilité HIGH ou CRITICAL corrigeable |
| Test dynamique (DAST) | OWASP ZAP | (rapport joint au pipeline) |
| Intégration | Containerlab | la segmentation ou une détection ne fonctionne pas |

Chaque contrôle est lui-même testé : des exemples volontairement non sécurisés (`tests/fixtures/`) doivent faire échouer Bandit et le contrôle réseau.

## Sécurité du portail web

- Mots de passe hachés et comparaisons à temps constant
- Jeton CSRF sur chaque formulaire
- Blocage d'une adresse IP après 5 échecs de connexion en 5 minutes
- En-têtes de sécurité (CSP, X-Frame-Options, nosniff…)
- Échappement automatique des sorties (XSS neutralisé)
- Conteneur sans privilèges (utilisateur dédié), image mise à jour
- Journaux JSON au format **ECS** (Elastic Common Schema)

## Détection

| Attaque | Détectée par |
|---|---|
| Ping depuis Internet | Suricata (sid 1000001) |
| Scan de ports | Suricata (sid 1000002) |
| Injection SQL | Suricata (sid 1000003) |
| XSS | Suricata (sid 1000004), neutralisée par l'application |
| Outil d'attaque (sqlmap, nikto…) | Suricata (sid 1000005) |
| Force brute sur /login | Suricata (sid 1000006) + application (blocage) |
| Path traversal | Suricata (sid 1000007) |

Suricata écoute l'interface Internet du pare-feu : il voit aussi les attaques que le pare-feu bloque.

---

## Démarrage rapide (Kali 4 Go)

### Prérequis

```bash
sudo apt update && sudo apt install -y docker.io docker-compose git make openssl python3
sudo usermod -aG docker $USER            # puis se déconnecter / reconnecter
bash -c "$(curl -sL https://get.containerlab.dev)"
```

Ajoute un fichier swap de 4 Go si ce n'est pas déjà fait : ELK en a besoin sur 4 Go de RAM.

### 1. Le labo (réseau, portail, IDS)

```bash
make env          # génère .env avec des mots de passe aléatoires
make deploy       # réseau + portail + Suricata
make test-fw      # 7 tests de segmentation
make trafic       # activité normale d'un employé
make attaque      # scénario d'attaque depuis Internet
make test-detection
```

Ou tout d'un coup : `make demo`.

### 2. Le SOC (ELK)

```bash
make elk-up         # 2 à 4 minutes au premier lancement
make kibana-setup   # vue de données + 3 règles d'alerte
make attaque        # relancer des attaques pour alimenter Kibana
make rapport        # rapport d'incident dans docs/rapports/
```

Kibana : <http://localhost:5601>, avec l'utilisateur `elastic` et le mot de passe `ELASTIC_PASSWORD` du fichier `.env`.
Le guide pour construire le tableau de bord est dans [docs/kibana.md](docs/kibana.md).

> **Économiser la RAM** : ferme les onglets inutiles de Firefox. Après une session, lance `make elk-down` puis `make destroy`.

### 3. Attaquer avec les vrais outils de Kali

```bash
make kali-connect    # le Kali rejoint le segment Internet (203.0.113.100)
nikto -h http://172.16.50.10:8000
sqlmap -u "http://172.16.50.10:8000/recherche?q=test" --batch
hydra -l admin -P /usr/share/wordlists/rockyou.txt.gz 172.16.50.10 -s 8000 http-post-form "/login:username=^USER^&password=^PASS^:Identifiants"
make kali-disconnect
```

Note : `hydra` sera bloqué par le jeton CSRF et le verrouillage. C'est voulu.
Si ton réseau domestique utilise déjà `192.168.10.0/24`, modifie cette plage dans le labo avant `kali-connect`.

---

## Structure du dépôt

```
lab.clab.yml              topologie Containerlab
config/frr/               routeurs (OSPF authentifié)
config/fw/firewall.sh     politique du pare-feu
config/suricata/          règles de détection
app/                      portail Flask, Dockerfile et tests unitaires
attacks/                  trafic normal et scénario d'attaque
tests/                    conformité réseau, segmentation, détection
elk/                      Elasticsearch, Kibana, Filebeat
soc/detect.py             chasse aux menaces et rapport d'incident
.github/workflows/        pipeline DevSecOps
```

## Pistes d'amélioration

- TLS entre les composants ELK et HTTPS devant le portail (reverse proxy)
- Réponse automatique : bloquer sur le pare-feu une IP signalée par Kibana
- Règles Suricata Emerging Threats (demande plus de RAM)
- Signature de l'image (cosign) et politique d'admission

## Auteur

**Papa Meissa Ndiaye**, étudiant en réseau et sécurité informatique (ISI Dakar), fondateur d'AYMEI TECH.
GitHub : [papameissa](https://github.com/papameissa). Licence MIT.
