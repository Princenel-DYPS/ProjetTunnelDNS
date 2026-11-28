"""
Decodeur UDP — NOUVEAU.
En-tete de 8 octets : port source, port destination, longueur, checksum.
"""

from protocoles import octets

UDP_LEN = 8


def decode(donnees: bytes) -> dict:
    """
    Decode un segment UDP.

    Retourne :
        port_source, port_destination, longueur, checksum, payload (bytes)
    """
    if len(donnees) < UDP_LEN:
        raise ValueError(
            f'segment trop court : {len(donnees)} octets, '
            f'{UDP_LEN} au minimum'
        )

    port_source = octets.lire_16(donnees, 0)
    port_destination = octets.lire_16(donnees, 2)
    longueur = octets.lire_16(donnees, 4)
    checksum = octets.lire_16(donnees, 6)
    payload = donnees[UDP_LEN:]

    return {
        'port_source': port_source,
        'port_destination': port_destination,
        'longueur': longueur,
        'checksum': checksum,
        'payload': payload,
    }


def resume(info: dict) -> str:
    """Resume lisible du segment UDP."""
    return f"UDP :{info['port_source']} -> :{info['port_destination']}"
