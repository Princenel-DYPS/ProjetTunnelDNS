"""
Point d'entree — Projet Tunnel DNS.
Lit un fichier .hex, decode chaque requete DNS et detecte les tunnels.

Format du .hex : @instant octets_hex_sans_espaces
"""

import sys
from protocoles import ethernet, ipv4, udp, dns
from detecteur_tunnel_dns import Detecteur

# Constantes
ETHERTYPE_IPV4 = 0x0800
PROTO_UDP = 17
PORT_DNS = 53


def lire_fichier_hex(chemin):
    """
    Lit un fichier .hex et retourne une liste de tuples (instant, octets).
    Format attendu : @instant octets_hex_sans_espaces
    """
    trames = []

    with open(chemin, "r") as f:
        for ligne in f:
            ligne = ligne.strip()
            if not ligne or not ligne.startswith("@"):
                continue

            parties = ligne.split(None, 1)
            if len(parties) < 2:
                continue

            instant = float(parties[0][1:])
            octets_hex = bytes.fromhex(parties[1])
            trames.append((instant, octets_hex))

    return trames


def analyser_trame(numero, instant, donnees_brutes):
    """
    Decode une trame : Ethernet -> IPv4 -> UDP -> DNS.
    Affiche les details si c'est une requete DNS.

    Retourne (paquet_dns, paquet_ip) ou (None, None).
    """
    try:
        eth = ethernet.decode(donnees_brutes)
    except ValueError:
        return None, None

    if eth['ethertype'] != ETHERTYPE_IPV4:
        return None, None

    try:
        ip = ipv4.decode(eth['payload'])
    except ValueError:
        return None, None

    if ip['protocol'] != PROTO_UDP:
        return None, None

    try:
        seg_udp = udp.decode(ip['payload'])
    except ValueError:
        return None, None

    if seg_udp['port_destination'] != PORT_DNS:
        return None, None

    try:
        paquet_dns = dns.decode(seg_udp['payload'])
    except ValueError:
        return None, None

    print(f"--- Trame #{numero} @ {instant:.3f}s ---")
    print(f"  {ethernet.resume(eth)}")
    print(f"  {ipv4.resume(ip)}")
    print(f"  {udp.resume(seg_udp)}")
    print(f"  {dns.resume(paquet_dns)}")
    print(f"  QNAME       : {paquet_dns['qname']}")
    print(f"  Type         : {paquet_dns['qtype_nom']} ({paquet_dns['qtype']})")
    print(f"  Classe       : {paquet_dns['qclass']}")
    print(f"  Transaction  : 0x{paquet_dns['transaction_id']:04x}")
    print(f"  Labels total : {paquet_dns['longueur_labels']} caracteres")
    print()

    return paquet_dns, ip


def main():
    """Point d'entree principal."""
    if len(sys.argv) < 2:
        chemin = "test_tunnel_dns.hex"
    else:
        chemin = sys.argv[1]

    print(f"=== Analyse de {chemin} ===\n")

    try:
        trames = lire_fichier_hex(chemin)
    except FileNotFoundError:
        print(f"Erreur : fichier '{chemin}' introuvable.")
        sys.exit(1)

    print(f"Trames lues : {len(trames)}\n")

    detecteur = Detecteur()
    nb_dns = 0

    for i, (instant, donnees) in enumerate(trames, start=1):
        paquet_dns, paquet_ip = analyser_trame(i, instant, donnees)
        if paquet_dns is not None:
            nb_dns += 1

            alerte = detecteur.examiner(paquet_ip, paquet_dns, instant, i)
            if alerte:
                print(alerte)
                print()

    print(f"=== Fin — {nb_dns} requetes DNS trouvees sur {len(trames)} trames ===")


if __name__ == "__main__":
    main()
