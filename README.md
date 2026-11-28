# Détecteur de Tunnel DNS

Projet du cours **Protocole de communication (025924)** — Collège La Cité, session automne 2026.

## Description

Analyseur de trafic DNS qui décode des trames brutes (fichier `.hex`) et détecte les tentatives de tunnel DNS par analyse de la longueur des labels et de la fréquence des requêtes suspectes vers un même domaine.

## Lancement

```bash
python3 main.py
```

Le programme analyse le fichier `test_tunnel_dns.hex` par défaut. On peut aussi spécifier un autre fichier :

```bash
python3 main.py mon_fichier.hex
```

## Sortie attendue

Le programme affiche :
1. Le décodage de chaque trame DNS (Ethernet → IPv4 → UDP → DNS)
2. Une **alerte** si un tunnel DNS est détecté
3. Un résumé final (nombre de requêtes traitées)

Avec le fichier de test fourni (130 trames) :
- 50 trames normales (google.com, facebook.com, etc.) → aucune alerte
- 80 trames tunnel (sous-domaines encodés vers evil.com) → 1 alerte à la trame #71

## Fichier de test

Le fichier `test_tunnel_dns.hex` est déjà inclus. Pour le régénérer :

```bash
python3 generer_trafic.py
```

## Structure du projet

```
ProjetTunnelDNS/
├── main.py                    # Point d'entrée — lecture du .hex et chaîne de décodage
├── detecteur_tunnel_dns.py    # Détecteur par fenêtre glissante
├── generer_trafic.py          # Génère le fichier de test .hex
├── test_tunnel_dns.hex        # Fichier de test (130 trames)
├── README.md                  # Ce fichier
└── protocoles/
    ├── __init__.py
    ├── octets.py              # Utilitaire de lecture d'octets
    ├── ethernet.py            # Décodeur Ethernet (14 octets)
    ├── ipv4.py                # Décodeur IPv4 (20+ octets)
    ├── udp.py                 # Décodeur UDP (8 octets)
    └── dns.py                 # Décodeur DNS (12 octets + QNAME)
```

## Règle de détection

Un tunnel DNS est signalé lorsque :
- La longueur totale des labels du QNAME dépasse **50 caractères**
- Plus de **20 requêtes suspectes** arrivent en **10 secondes** vers le même domaine de base

## Auteur

Princenel Djomo — Technologie du génie informatique, Collège La Cité
