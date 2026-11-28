"""
Generateur de trafic DNS — fabrique test_tunnel_dns.hex.
Trafic normal (~50 trames) + trafic tunnel (~80 trames en rafale).
"""

import struct
import random

# Fichier de sortie
FICHIER_SORTIE = "test_tunnel_dns.hex"

# Domaines normaux
DOMAINES_NORMAUX = [
    "google.com", "facebook.com", "youtube.com", "amazon.ca",
    "wikipedia.org", "reddit.com", "github.com", "netflix.com",
    "twitter.com", "instagram.com", "linkedin.com", "apple.com",
    "microsoft.com", "stackoverflow.com", "cnn.com", "bbc.com",
    "spotify.com", "twitch.tv", "discord.com", "zoom.us",
    "mail.google.com", "docs.google.com", "drive.google.com",
    "www.amazon.ca", "en.wikipedia.org", "old.reddit.com",
]

# Domaine du tunnel
DOMAINE_TUNNEL = "tunnel.evil.com"

# Alphabet base32 pour simuler l'encodage
ALPHABET_BASE32 = "abcdefghijklmnopqrstuvwxyz234567"

# IP source et destination
IP_CLIENT = "192.168.1.100"
IP_DNS = "8.8.8.8"


def construire_trame_dns(ip_src, ip_dst, qname, tx_id, qtype=1):
    """Construit une trame Ethernet + IPv4 + UDP + DNS complete."""

    # --- DNS ---
    dns_header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)

    dns_question = b""
    for label in qname.split("."):
        dns_question += bytes([len(label)]) + label.encode("ascii")
    dns_question += b"\x00"
    dns_question += struct.pack("!HH", qtype, 1)

    dns_payload = dns_header + dns_question

    # --- UDP ---
    port_src = random.randint(1024, 65535)
    udp_len = 8 + len(dns_payload)
    udp_segment = struct.pack("!HHHH", port_src, 53, udp_len, 0) + dns_payload

    # --- IPv4 ---
    ip_total = 20 + len(udp_segment)
    ip_header = struct.pack("!BBHHHBBH4s4s",
        0x45, 0x00, ip_total, tx_id & 0xFFFF, 0x4000,
        64, 17, 0x0000,
        bytes(int(x) for x in ip_src.split(".")),
        bytes(int(x) for x in ip_dst.split(".")),
    )

    # --- Ethernet ---
    mac_src = b"\x00\x11\x22\x33\x44\x55"
    mac_dst = b"\xaa\xbb\xcc\xdd\xee\xff"

    return mac_dst + mac_src + struct.pack("!H", 0x0800) + ip_header + udp_segment


def generer_sous_domaine_tunnel(longueur=55):
    """Genere un sous-domaine aleatoire simulant un encodage base32."""
    return "".join(random.choice(ALPHABET_BASE32) for _ in range(longueur))


def main():
    random.seed(42)  # Reproductible
    trames = []
    tx_id = 0x0001
    instant = 0.0

    # --- Trafic normal : ~50 trames, espacees de 0.2 a 2.0 secondes ---
    for i in range(50):
        domaine = random.choice(DOMAINES_NORMAUX)
        trames.append((instant, construire_trame_dns(IP_CLIENT, IP_DNS, domaine, tx_id)))
        tx_id += 1
        instant += random.uniform(0.2, 2.0)

    # --- Trafic tunnel : ~80 trames en rafale vers tunnel.evil.com ---
    debut_tunnel = instant + 1.0
    instant = debut_tunnel

    for i in range(80):
        sous_domaine = generer_sous_domaine_tunnel()
        qname = f"{sous_domaine}.{DOMAINE_TUNNEL}"
        trames.append((instant, construire_trame_dns(IP_CLIENT, IP_DNS, qname, tx_id)))
        tx_id += 1
        instant += random.uniform(0.05, 0.15)  # Rafale rapide

    # --- Ecriture du fichier ---
    with open(FICHIER_SORTIE, "w") as f:
        for t, octets_bruts in trames:
            f.write(f"@{t:.3f} {octets_bruts.hex()}\n")

    print(f"{FICHIER_SORTIE} genere : {len(trames)} trames")
    print(f"  Normales : 50 (de @0.000s a @~{debut_tunnel - 1:.1f}s)")
    print(f"  Tunnel   : 80 (de @{debut_tunnel:.1f}s a @{instant:.1f}s)")


if __name__ == "__main__":
    main()
