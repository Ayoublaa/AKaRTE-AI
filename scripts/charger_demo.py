"""Charge la démonstration SYNTHÉTIQUE dans la base locale (aucun scan, aucun réseau)."""
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))
from akarte import create_app  # noqa: E402

DONNEES = RACINE / "data" / "sample"
ENVOIS = [
    ("nmap", "synthetique_scan_1_versions.xml", {}),
    ("nmap", "synthetique_scan_2_rapide.xml", {}),
    ("profil", "synthetique_profil_entreprise.json", {}),
    ("reference", "synthetique_reference.json", {}),
    ("analyse", "synthetique_analyse_A.json", {"approche": "A", "analyste": "Données synthétiques", "minutes": "20"}),
    ("analyse", "synthetique_analyse_B.json", {"approche": "B", "analyste": "Données synthétiques",
                                               "modele": "SYNTHETIQUE", "minutes": "2"}),
]


def charger(app):
    client = app.test_client()
    client.get("/")
    for genre, nom, champs in ENVOIS:
        with client.session_transaction() as s:
            champs = dict(champs, jeton=s["jeton"])
        with open(DONNEES / nom, "rb") as f:
            client.post(f"/importer/{genre}", data=dict(champs, fichier=(f, nom)))
        with client.session_transaction() as s:
            for _, texte in s.pop("_flashes", []):
                print("-", texte)


if __name__ == "__main__":
    charger(create_app())
