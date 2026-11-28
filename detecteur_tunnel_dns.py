"""
Detecteur de tunnel DNS.
Repere les requetes suspectes par la longueur des labels et la frequence
vers un meme domaine de base dans une fenetre glissante.
"""

# Seuils de detection
SEUIL_LONGUEUR = 50          # caracteres totaux dans les labels
SEUIL_REQUETES = 20          # requetes suspectes avant alerte
FENETRE = 10.0               # secondes de la fenetre glissante


class Detecteur:
    """Detecteur de tunnel DNS par analyse de frequence."""

    def __init__(self):
        # dict : domaine_de_base -> liste de (instant, numero_trame)
        self.fenetres = {}
        # set des domaines deja alertes (eviter les doublons)
        self.alertes_emises = set()

    def _domaine_de_base(self, qname):
        """
        Extrait le domaine de base (les 2 derniers labels).
        Exemple : "abc123.tunnel.evil.com" -> "evil.com"
        """
        labels = qname.split(".")
        if len(labels) >= 2:
            return ".".join(labels[-2:])
        return qname

    def examiner(self, paquet_ip, paquet_dns, instant, numero):
        """
        Examine une requete DNS et decide si c'est un tunnel.

        Parametres :
            paquet_ip   : dict retourne par ipv4.decode()
            paquet_dns  : dict retourne par dns.decode()
            instant     : float, temps en secondes
            numero      : int, numero de la trame

        Retourne :
            str avec le message d'alerte, ou None si rien a signaler.
        """
        # 1. Filtrer : seulement les requetes (QR = 0)
        if paquet_dns['qr']:
            return None

        # 2. Extraire le domaine de base
        domaine = self._domaine_de_base(paquet_dns['qname'])

        # 3. Verifier si suspect (longueur des labels > seuil)
        if paquet_dns['longueur_labels'] <= SEUIL_LONGUEUR:
            return None

        # 4. Ajouter a la fenetre de ce domaine
        if domaine not in self.fenetres:
            self.fenetres[domaine] = []

        self.fenetres[domaine].append((instant, numero))

        # 5. Retirer les entrees trop vieilles (> FENETRE secondes)
        self.fenetres[domaine] = [
            (t, n) for t, n in self.fenetres[domaine]
            if instant - t <= FENETRE
        ]

        # 6. Decision : assez de requetes suspectes ?
        if len(self.fenetres[domaine]) > SEUIL_REQUETES:
            if domaine not in self.alertes_emises:
                self.alertes_emises.add(domaine)

                # Collecter les IPs sources
                sources = set()
                sources.add(paquet_ip['source_address'])

                numeros = [n for _, n in self.fenetres[domaine]]

                return (
                    f"*** ALERTE TUNNEL DNS ***\n"
                    f"  Domaine suspect  : {domaine}\n"
                    f"  Requetes en {FENETRE}s : {len(self.fenetres[domaine])}\n"
                    f"  Source(s) IP     : {', '.join(sources)}\n"
                    f"  Premiere trame   : #{numeros[0]}\n"
                    f"  Trame declenchante : #{numero}"
                )

        return None
