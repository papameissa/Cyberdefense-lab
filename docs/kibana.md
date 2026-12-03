# Guide Kibana : construire le tableau de bord SOC

Prérequis : `make elk-up`, `make kibana-setup`, puis `make trafic` et `make attaque` pour avoir des données.

Connexion : <http://localhost:5601>, utilisateur `elastic`, mot de passe `ELASTIC_PASSWORD` du fichier `.env`.

## 1. Explorer les journaux (Discover)

Menu **Analytics → Discover**, vue de données **SOC - tous les journaux**, période **Last 1 hour**.

Requêtes KQL utiles :

| Objectif | Requête |
|---|---|
| Toutes les alertes de l'IDS | `suricata.event_type : "alert"` |
| Échecs de connexion | `event.action : "login_failure"` |
| Adresses bloquées | `event.action : "login_blocked"` |
| Tout ce qu'a fait l'attaquant | `source.ip : "203.0.113.66"` |
| Injections SQL | `suricata.alert.signature : *SQL*` |
| Erreurs du portail | `log_source : "app" and http.response.status_code >= 400` |

Astuce : ajoute les colonnes `source.ip`, `event.action` et `suricata.alert.signature`.

## 2. Créer les visualisations (Lens)

Menu **Analytics → Dashboards → Create dashboard → Create visualization**.

| # | Visualisation | Type | Configuration |
|---|---|---|---|
| 1 | Alertes par signature | Bar horizontal | Filtre `suricata.event_type : "alert"`, axe vertical : *Top values* de `suricata.alert.signature` |
| 2 | Échecs de connexion par IP | Bar vertical | Filtre `event.action : "login_failure"`, axe horizontal : *Top values* de `source.ip` |
| 3 | Activité dans le temps | Line | Axe horizontal : `@timestamp`, ventilation par `log_source` |
| 4 | Adresses bloquées | Metric | Filtre `event.action : "login_blocked"`, *Unique count* de `source.ip` |
| 5 | Codes HTTP du portail | Donut | Filtre `log_source : "app"`, tranches : `http.response.status_code` |

Enregistre le tableau de bord sous le nom **SOC - Vue d'ensemble**.

## 3. Les règles d'alerte

`make kibana-setup` crée trois règles, visibles dans **Stack Management → Rules** :

| Règle | Déclenchement |
|---|---|
| SOC - Force brute sur le portail | 5 échecs de connexion ou plus en 5 minutes |
| SOC - Adresse bloquée après échecs | au moins un blocage |
| SOC - Alerte Suricata | au moins une alerte IDS |

Après `make attaque`, attends 1 à 2 minutes : les alertes apparaissent dans **Observability → Alerts**.

## 4. Captures pour le portfolio

1. Le tableau de bord SOC juste après `make attaque`
2. Discover filtré sur `source.ip : "203.0.113.66"`, qui montre la chronologie complète de l'attaque
3. Les règles déclenchées
4. Le rapport généré par `make rapport`
5. Le pipeline GitHub Actions entièrement au vert
