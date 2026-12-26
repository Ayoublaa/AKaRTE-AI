"""Import de fichiers DÉJÀ produits : XML Nmap et profil d'entreprise fictive.

AKaRTE AI ne lance aucun scan. Ce module lit un fichier, le contrôle,
puis relie chaque observation à la ligne exacte qui la prouve.
"""
import hashlib
import io
import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path
from xml.sax import SAXException
from xml.sax.handler import ContentHandler

from defusedxml.common import DefusedXmlException
from defusedxml.sax import make_parser

from .db import maintenant


class ErreurImport(ValueError):
    """Erreur expliquée à l'utilisateur."""


class LecteurNmap(ContentHandler):
    """Lecture SAX : elle donne le numéro de ligne de chaque balise."""

    def __init__(self):
        super().__init__()
        self.racine = None
        self.debut = None
        self.commande = ""
        self.hotes = []
        self.ignores = 0
        self._hote = self._port = None

    def startElement(self, nom, a):
        if self.racine is None:
            self.racine = nom
        if nom == "nmaprun":
            self.commande = a.get("args", "")
            if a.get("start", "").isdigit():
                self.debut = datetime.fromtimestamp(int(a["start"]), timezone.utc)
        elif nom == "host":
            self._hote = {"ip": None, "nom": None, "actif": True, "ports": []}
        elif self._hote is None:
            return
        elif nom == "status":
            self._hote["actif"] = a.get("state") == "up"
        elif nom == "address" and a.get("addrtype") in ("ipv4", "ipv6"):
            self._hote["ip"] = a.get("addr")  # l'adresse MAC est volontairement ignorée
        elif nom == "hostname" and not self._hote["nom"]:
            self._hote["nom"] = a.get("name")
        elif nom == "port":
            self._port = {"port": int(a["portid"]), "proto": a.get("protocol", "tcp"),
                          "ligne": self._locator.getLineNumber(), "etat": None,
                          "service": None, "produit": None, "version": None}
        elif nom == "state" and self._port is not None:
            self._port["etat"] = a.get("state")
        elif nom == "service" and self._port is not None:
            service = a.get("name")
            if a.get("tunnel") == "ssl":
                service = "https" if service == "http" else f"ssl/{service}"
            self._port.update(service=service, produit=a.get("product"),
                              version=a.get("version"))

    def endElement(self, nom):
        if nom == "port" and self._port is not None:
            if self._port["etat"] == "open":
                self._hote["ports"].append(self._port)
            else:
                self.ignores += 1
            self._port = None
        elif nom == "host" and self._hote is not None:
            if self._hote["ip"] and self._hote["actif"]:
                self.hotes.append(self._hote)
            self._hote = None


def lire_nmap(contenu: bytes) -> LecteurNmap:
    lecteur = LecteurNmap()
    analyseur = make_parser()
    analyseur.setContentHandler(lecteur)
    try:
        analyseur.parse(io.BytesIO(contenu))
    except DefusedXmlException as e:
        raise ErreurImport("XML refusé : il contient des entités interdites.") from e
    except (SAXException, KeyError, ValueError) as e:
        raise ErreurImport(f"XML illisible ou incomplet : {e}") from e
    if lecteur.racine != "nmaprun":
        raise ErreurImport("Ce fichier n'est pas un export XML de Nmap (option -oX).")
    return lecteur


def trouver_segment(ip, segments):
    adresse = ipaddress.ip_address(ip)
    for s in segments:
        if any(adresse in ipaddress.ip_network(a) for a in s["adresses"]):
            return s
    return None


def _enregistrer_source(db, jeu, type_, nom, contenu, dossier, collecte, commande):
    empreinte = hashlib.sha256(contenu).hexdigest()
    if db.execute("SELECT 1 FROM sources WHERE jeu_id=? AND sha256=?",
                  (jeu["id"], empreinte)).fetchone():
        raise ErreurImport("Ce fichier a déjà été importé dans ce jeu (même empreinte SHA-256).")
    Path(dossier).mkdir(parents=True, exist_ok=True)
    (Path(dossier) / empreinte).write_bytes(contenu)  # original conservé tel quel
    return db.execute(
        "INSERT INTO sources (jeu_id,type,nom,sha256,collecte_le,commande,importe_le) "
        "VALUES (?,?,?,?,?,?,?)",
        (jeu["id"], type_, nom, empreinte, collecte, commande, maintenant())).lastrowid


def importer_nmap(db, jeu, nom, contenu, perimetre, dossier):
    lecteur = lire_nmap(contenu)
    segments = perimetre[jeu["origine"]]
    hors = [h["ip"] for h in lecteur.hotes if trouver_segment(h["ip"], segments) is None]
    if hors:
        raise ErreurImport("Import refusé : adresses hors du périmètre autorisé : " + ", ".join(hors))
    bilan = {"nouvelles": 0, "dedupliquees": 0, "conflits": 0, "ignores": lecteur.ignores}
    with db:  # transaction : tout est importé, ou rien
        source = _enregistrer_source(
            db, jeu, "nmap", nom, contenu, dossier,
            lecteur.debut.isoformat() if lecteur.debut else None, lecteur.commande)
        for h in lecteur.hotes:
            actif = _actif(db, jeu, h, trouver_segment(h["ip"], segments))
            for p in h["ports"]:
                bilan[_observation(db, actif, source, p)] += 1
    return bilan


def _actif(db, jeu, h, segment):
    ligne = db.execute("SELECT id, nom FROM actifs WHERE jeu_id=? AND ip=?",
                       (jeu["id"], h["ip"])).fetchone()
    if ligne:
        if h["nom"] and not ligne["nom"]:
            db.execute("UPDATE actifs SET nom=? WHERE id=?", (h["nom"], ligne["id"]))
        return ligne["id"]
    n = db.execute("SELECT COUNT(*) FROM actifs WHERE jeu_id=?", (jeu["id"],)).fetchone()[0]
    return db.execute(
        "INSERT INTO actifs (jeu_id,alias,ip,nom,segment,exposition) VALUES (?,?,?,?,?,?)",
        (jeu["id"], f"H{n + 1:02d}", h["ip"], h["nom"], segment["nom"],
         segment["exposition"])).lastrowid


def _observation(db, actif, source, p):
    """Déduplication : même hôte + port + protocole = une observation, plusieurs preuves."""
    ancienne = db.execute("SELECT * FROM observations WHERE actif_id=? AND port=? AND proto=?",
                          (actif, p["port"], p["proto"])).fetchone()
    if ancienne is None:
        obs = db.execute(
            "INSERT INTO observations (actif_id,port,proto,service,produit,version) "
            "VALUES (?,?,?,?,?,?)",
            (actif, p["port"], p["proto"], p["service"], p["produit"], p["version"])).lastrowid
        resultat = "nouvelles"
    else:
        obs, resultat = ancienne["id"], "dedupliquees"
        conflit = any(p[c] and ancienne[c] and p[c] != ancienne[c] for c in ("produit", "version"))
        db.execute("UPDATE observations SET service=COALESCE(service,?), produit=COALESCE(produit,?),"
                   " version=COALESCE(version,?), conflit=MAX(conflit,?) WHERE id=?",
                   (p["service"], p["produit"], p["version"], int(conflit), obs))
        if conflit:
            resultat = "conflits"
    db.execute("INSERT INTO preuves (observation_id,source_id,ligne,service,produit,version) "
               "VALUES (?,?,?,?,?,?)",
               (obs, source, p["ligne"], p["service"], p["produit"], p["version"]))
    return resultat


def importer_profil(db, jeu, nom, contenu, dossier):
    try:
        profil = json.loads(contenu.decode("utf-8-sig"))
        elements = [(str(e["type"]), str(e["valeur"]), str(e["provenance"]))
                    for e in profil["elements"]]
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as e:
        raise ErreurImport(f"Profil JSON invalide : {e}") from e
    if profil.get("fictif") is not True:
        raise ErreurImport('Import refusé : le profil doit déclarer "fictif": true.')
    with db:
        source = _enregistrer_source(db, jeu, "profil", nom, contenu, dossier, None, None)
        db.executemany("INSERT INTO elements_profil (source_id,type,valeur,provenance) "
                       "VALUES (?,?,?,?)", [(source, *e) for e in elements])
    return len(elements)
