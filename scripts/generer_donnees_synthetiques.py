"""Génère des données SYNTHÉTIQUES (adresses de documentation RFC 5737).

Aucun scan n'est exécuté. Les erreurs de l'analyse B sont volontaires : elles
servent à tester la validation, et ne mesurent les performances d'aucune IA.
"""
import json
from pathlib import Path
from xml.sax.saxutils import quoteattr as q

SORTIE = Path(__file__).resolve().parent.parent / "data" / "sample"
HOTES = [
    ("203.0.113.10", "web.exemple.invalid", [(22, "ssh", "OpenSSH", "8.4p1"), (80, "http", "Apache httpd", "2.4.38"), (443, "https", "Apache httpd", "2.4.38")]),
    ("203.0.113.21", "ftp.exemple.invalid", [(21, "ftp", "ProFTPD", "1.3.5"), (23, "telnet", "Linux telnetd", None)]),
    ("198.51.100.11", "bdd.exemple.invalid", [(22, "ssh", "OpenSSH", "8.4p1"), (3306, "mysql", "MySQL", "5.7.33")]),
    ("198.51.100.12", "fichiers.exemple.invalid", [(139, "netbios-ssn", "Samba smbd", None), (445, "microsoft-ds", "Samba smbd", "4.9.5")]),
    ("198.51.100.13", "app.exemple.invalid", [(22, "ssh", "OpenSSH", "7.9p1"), (8080, "http-proxy", "Apache Tomcat", "9.0.31")]),
    ("192.0.2.5", "admin.exemple.invalid", [(22, "ssh", "OpenSSH", "8.4p1"), (53, "domain", "ISC BIND", "9.11.5"), (5900, "vnc", "VNC", None)]),
]

PRIORITES = {21: "elevee", 23: "elevee", 139: "elevee", 445: "elevee", 3306: "elevee", 5900: "elevee",
             80: "moyenne", 8080: "moyenne", 22: "faible", 53: "faible", 443: "faible", 8443: "faible"}


def scan(nom, debut, hotes, versions):
    x = ['<?xml version="1.0" encoding="UTF-8"?>', '<!DOCTYPE nmaprun>',
         '<!-- DONNEES SYNTHETIQUES : aucun scan reel -->',
         f'<nmaprun scanner="nmap" args="DONNEES SYNTHETIQUES" start="{debut}" version="synthetique">']
    for ip, hote, ports in hotes:
        x += ['<host>', '<status state="up"/>', f'<address addr="{ip}" addrtype="ipv4"/>',
              f'<hostnames><hostname name="{hote}" type="PTR"/></hostnames>', '<ports>']
        for port, service, produit, version in ports:
            detail = (f' product={q(produit)}' + (f' version={q(version)}' if version else '')) if versions else ''
            x += [f'<port protocol="tcp" portid="{port}">', '<state state="open"/>',
                  f'<service name="{service}"{detail}/>', '</port>']
        x += ['<port protocol="tcp" portid="9999">', '<state state="closed"/>', '</port>', '</ports>', '</host>']
    x += ['</nmaprun>', '']
    (SORTIE / nom).write_text("\n".join(x), encoding="utf-8")


def ecrire(nom, contenu):
    (SORTIE / nom).write_text(json.dumps(contenu, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def fait(h, port, service, version, preuves, texte=None):
    return {"texte": texte or f"{h} expose {service} sur le port {port}/tcp" + (f" ({version})." if version else "."),
            "nature": "observation", "hote": h, "port": port, "proto": "tcp", "service": service,
            "version": version, "priorite": PRIORITES[port], "preuves": preuves}


def avis(nature, h, texte, preuves, port=None):
    return {"texte": texte, "nature": nature, "hote": h, "port": port, "proto": "tcp" if port else None,
            "service": None, "version": None, "preuves": preuves}


if __name__ == "__main__":
    SORTIE.mkdir(parents=True, exist_ok=True)
    scan("synthetique_scan_1_versions.xml", 1767225600, HOTES, True)
    scan("synthetique_scan_2_rapide.xml", 1767229200, HOTES[:4], False)
    vrais, n = [], 0
    for i, (_, _, ports) in enumerate(HOTES, 1):
        for port, service, produit, version in ports:
            n += 1
            vrais.append(fait(f"H{i:02d}", port, service, " ".join(x for x in (produit, version) if x), [f"OBS-{n:04d}"]))
    ecrire("synthetique_reference.json", {"affirmations": vrais})
    # A : un oubli (Samba 139)
    ecrire("synthetique_analyse_A.json", {"affirmations": [v for v in vrais if v["port"] != 139]})
    # B : version fausse, port inventé, doublon, deux oublis, fausse référence, interprétations
    b = [dict(v) for v in vrais if v["port"] not in (53, 139)]
    mysql = next(v for v in b if v["port"] == 3306)
    mysql.update(version="MySQL 8.0.21", texte="H03 expose mysql sur le port 3306/tcp (MySQL 8.0.21).")
    next(v for v in b if v["port"] == 5900)["priorite"] = "faible"
    b.append(fait("H05", 8443, "https", None, ["OBS-0099"]))
    b.append(fait("H01", 80, "http", "Apache httpd 2.4.38", ["OBS-0002"], "Le serveur web Apache de H01 est accessible en HTTP."))
    b += [avis("interpretation", "H02", "H02 transmet des identifiants en clair, car FTP et Telnet ne chiffrent pas.", ["OBS-0004", "OBS-0005"]),
          avis("interpretation", None, "H01, H03 et H06 partagent la même version d'OpenSSH, ce qui suggère une image commune.", ["OBS-0001", "OBS-0006", "OBS-0012"]),
          avis("hypothese", "H04", "Le partage Samba de H04 pourrait accepter des sessions anonymes.", ["OBS-0009"], 445),
          avis("hypothese", "H05", "H05 est probablement administré par un prestataire externe.", [])]
    ecrire("synthetique_analyse_B.json", {"affirmations": b})
    ecrire("synthetique_profil_entreprise.json", {
        "fictif": True, "entreprise": "Exemple Logistique (entreprise fictive)",
        "elements": [
            {"type": "Domaine", "valeur": "exemple.invalid", "provenance": "Fiche fictive, section 1"},
            {"type": "Activité", "valeur": "Transport et entreposage", "provenance": "Fiche fictive, section 1"},
            {"type": "Technologie", "valeur": "Offre d'emploi fictive citant Apache et MySQL", "provenance": "Fiche fictive, section 2"},
            {"type": "Contact", "valeur": "contact@exemple.invalid", "provenance": "Fiche fictive, section 3"}]})
    print("Données synthétiques créées dans", SORTIE)
