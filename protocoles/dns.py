"""
Decodeur DNS — NOUVEAU.
En-tete de 12 octets + section Question (QNAME + QTYPE + QCLASS).
"""

from protocoles import octets

DNS_LEN = 12                 # en-tete DNS

# Types DNS courants
TYPES_DNS = {
    1: "A",
    2: "NS",
    5: "CNAME",
    10: "NULL",
    15: "MX",
    16: "TXT",
    28: "AAAA",
}


def _decoder_qname(donnees, offset):
    """
    Decode le QNAME a partir de l'offset donne.
    Chaque label = [longueur(1 octet)][caracteres...], termine par 0x00.

    Retourne :
        qname (str)           : nom de domaine (ex: "google.com")
        longueur_labels (int) : somme des longueurs de tous les labels
        nouvel_offset (int)   : position apres le QNAME
    """
    labels = []
    longueur_labels = 0

    while offset < len(donnees):
        longueur = donnees[offset]
        offset += 1

        if longueur == 0:
            break

        if offset + longueur > len(donnees):
            break

        label = donnees[offset:offset + longueur].decode("ascii", errors="replace")
        labels.append(label)
        longueur_labels += longueur
        offset += longueur

    qname = ".".join(labels)
    return qname, longueur_labels, offset


def decode(donnees: bytes) -> dict:
    """
    Decode un message DNS.

    Retourne :
        transaction_id (int)
        qr (bool)             : True = reponse, False = requete
        qdcount (int)         : nombre de questions
        ancount (int)         : nombre de reponses
        qname (str)           : nom de domaine interroge
        qtype (int)           : type de requete
        qtype_nom (str)       : nom lisible du type
        qclass (int)          : classe
        longueur_labels (int) : somme des longueurs des labels du QNAME
    """
    if len(donnees) < DNS_LEN:
        raise ValueError(
            f'message DNS trop court : {len(donnees)} octets, '
            f'{DNS_LEN} au minimum'
        )

    transaction_id = octets.lire_16(donnees, 0)
    flags = octets.lire_16(donnees, 2)
    qdcount = octets.lire_16(donnees, 4)
    ancount = octets.lire_16(donnees, 6)

    # Bit QR : bit 15 des flags (0 = requete, 1 = reponse)
    qr = bool((flags >> 15) & 1)

    # Decoder la section Question (premiere question seulement)
    qname = ""
    qtype = 0
    qclass = 0
    longueur_labels = 0

    if qdcount > 0 and len(donnees) > DNS_LEN:
        qname, longueur_labels, offset = _decoder_qname(donnees, DNS_LEN)

        # QTYPE (2 octets) + QCLASS (2 octets) apres le QNAME
        if offset + 4 <= len(donnees):
            qtype = octets.lire_16(donnees, offset)
            qclass = octets.lire_16(donnees, offset + 2)

    qtype_nom = TYPES_DNS.get(qtype, str(qtype))

    return {
        'transaction_id': transaction_id,
        'qr': qr,
        'qdcount': qdcount,
        'ancount': ancount,
        'qname': qname,
        'qtype': qtype,
        'qtype_nom': qtype_nom,
        'qclass': qclass,
        'longueur_labels': longueur_labels,
    }


def resume(info: dict) -> str:
    """Resume lisible du message DNS."""
    type_msg = "reponse" if info['qr'] else "requete"
    return f"DNS {type_msg} {info['qname']} ({info['qtype_nom']})"
