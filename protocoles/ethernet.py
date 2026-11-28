"""
Decodage de l'en-tete Ethernet.
Reutilise du Sniffer, adapte pour le projet Tunnel DNS.
"""

from protocoles import octets

ETH_LEN = 14                 # destination 6 + source 6 + type 2

ETHERTYPE_IPV4 = 0x0800


def format_mac(adresse: bytes) -> str:
    """Met une adresse physique en forme lisible."""
    return ':'.join(f'{octet:02x}' for octet in adresse)


def decode(donnees: bytes) -> dict:
    """
    Decode l'en-tete Ethernet.

    Retourne :
        destination (str), source (str), ethertype (int), payload (bytes)
    """
    if len(donnees) < ETH_LEN:
        raise ValueError(
            f'trame trop courte : {len(donnees)} octets, '
            f'{ETH_LEN} au minimum'
        )

    destination = donnees[0:6]
    source = donnees[6:12]
    ethertype = octets.lire_16(donnees, 12)

    return {
        'destination': format_mac(destination),
        'source': format_mac(source),
        'ethertype': ethertype,
        'payload': donnees[ETH_LEN:],
    }


def resume(info: dict) -> str:
    """Resume lisible de la trame Ethernet."""
    return (
        f"Ethernet {info['source']} -> {info['destination']} "
        f"(0x{info['ethertype']:04x})"
    )
