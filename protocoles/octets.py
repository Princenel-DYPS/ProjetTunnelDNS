"""
Utilitaire de lecture d'octets — version minimale pour le projet Tunnel DNS.
"""

import struct


def lire_16(donnees, offset):
    """Lit 2 octets en big-endian et retourne un entier."""
    return struct.unpack("!H", donnees[offset:offset + 2])[0]
