"""
Decodage de l'en-tete IPv4.
Adapte du Sniffer pour le projet Tunnel DNS.
"""

from protocoles import octets

IP_LEN = 20                  # en-tete sans options

PROTOCOLE_UDP = 17


def format_ip(adresse: bytes) -> str:
    """Met une adresse IPv4 en forme lisible."""
    return '.'.join(str(octet) for octet in adresse)


def decode(donnees: bytes) -> dict:
    """
    Decode un en-tete IPv4.

    Retourne :
        version, header_length, total_length, protocol,
        source_address, destination_address, payload (bytes)
    """
    if len(donnees) < IP_LEN:
        raise ValueError(
            f'paquet trop court : {len(donnees)} octets, '
            f'{IP_LEN} au minimum'
        )

    version = donnees[0] >> 4
    header_length = donnees[0] & 0x0F
    taille_entete = header_length * 4

    total_length = octets.lire_16(donnees, 2)
    protocol = donnees[9]
    source_address = format_ip(donnees[12:16])
    destination_address = format_ip(donnees[16:20])
    payload = donnees[taille_entete:]

    return {
        'version': version,
        'header_length': header_length,
        'total_length': total_length,
        'protocol': protocol,
        'source_address': source_address,
        'destination_address': destination_address,
        'payload': payload,
    }


def resume(info: dict) -> str:
    """Resume lisible du paquet IPv4."""
    return (
        f"IPv4 {info['source_address']} -> {info['destination_address']} "
        f"(proto={info['protocol']})"
    )
