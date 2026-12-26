"""Tests automatiques. Lancer : python -m pytest"""
import copy
import json
import re
from pathlib import Path

import pytest

from akarte import create_app
from akarte.collecte import ErreurImport, importer_nmap, lire_nmap
from akarte.ia import lire_affirmations, versions_compatibles
from akarte.metriques import evaluer

DONNEES = Path(__file__).resolve().parent.parent / "data" / "sample"
PERIMETRE = {"laboratoire": [{"adresses": ["10.6.6.0/24"], "nom": "Lab", "exposition": 2}],
             "synthetique": [{"adresses": ["203.0.113.0/24"], "nom": "DMZ", "exposition": 3},
                             {"adresses": ["198.51.100.0/24"], "nom": "Serveurs", "exposition": 2},
                             {"adresses": ["192.0.2.0/24"], "nom": "Admin", "exposition": 1}]}


def xml(ip="10.6.6.12", debut=1798000000):
    return (f'<nmaprun args="t" start="{debut}"><host><status state="up"/><address addr="{ip}" addrtype="ipv4"/>'
            '<ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports>'
            '</host></nmaprun>').encode()


@pytest.fixture
def app(tmp_path):
    return create_app(tmp_path, copy.deepcopy(PERIMETRE))


@pytest.fixture
def client(app):
    c = app.test_client()
    c.get("/")
    return c


def poster(c, url, **champs):
    with c.session_transaction() as s:
        champs["jeton"] = s["jeton"]
    return c.post(url, data=champs, follow_redirects=True, content_type="multipart/form-data").get_data(as_text=True)


def fichier(c, genre, nom, **champs):
    with open(DONNEES / nom, "rb") as f:
        return poster(c, f"/importer/{genre}", fichier=(f, nom), **champs)


@pytest.fixture
def charge(client):
    fichier(client, "nmap", "synthetique_scan_1_versions.xml")
    fichier(client, "nmap", "synthetique_scan_2_rapide.xml")
    fichier(client, "reference", "synthetique_reference.json")
    fichier(client, "analyse", "synthetique_analyse_A.json", approche="A", analyste="Synthétique", minutes="20")
    fichier(client, "analyse", "synthetique_analyse_B.json", approche="B", analyste="Synthétique",
            modele="SYNTHETIQUE", minutes="2")
    return client


def bench(c):
    return {x["approche"]: x for x in c.get("/export/benchmark").get_json()["resultats"]}


def test_deduplication_garde_toutes_les_preuves(charge, app):
    import sqlite3
    db = sqlite3.connect(app.config["BASE"])
    assert db.execute("SELECT COUNT(*) FROM observations").fetchone()[0] == 14
    assert db.execute("SELECT COUNT(*) FROM preuves").fetchone()[0] == 14 + 9
    assert db.execute("SELECT SUM(conflit) FROM observations").fetchone()[0] == 0


def test_import_deux_fois_refuse(charge):
    assert "déjà été importé" in fichier(charge, "nmap", "synthetique_scan_1_versions.xml")


def test_preuve_pointe_la_bonne_ligne(charge):
    page = charge.get("/preuve/2").get_data(as_text=True)
    cible = re.search(r'class="cible">(.*?)</span>', page, re.S).group(1)
    assert "portid=&#34;80&#34;" in cible and "Intégrité vérifiée" in page


def test_preuve_modifiee_detectee(charge, app):
    for f in Path(app.config["PREUVES"]).iterdir():
        f.write_bytes(f.read_bytes() + b" ")
    assert "Fichier absent ou modifié" in charge.get("/preuve/2").get_data(as_text=True)


def test_benchmark_avant_validation(charge):
    r = bench(charge)
    assert r["A"]["mesure"] == pytest.approx({"exactes": 13, "incorrectes": 0, "omissions": 1, "doublons": 0,
                                              "precision": 1, "rappel": 13 / 14, "f1": 26 / 27,
                                              "priorites_comparees": 13, "accord_priorite": 1})
    b = r["B"]["mesure"]
    assert (b["exactes"], b["incorrectes"], b["omissions"], b["doublons"]) == (11, 2, 3, 1)
    assert r["C"]["mesure"] is None and "attente" in r["C"]["raison"]


def test_validation_complete_rend_c_calculable(charge, app):
    import sqlite3
    lignes = sqlite3.connect(app.config["BASE"]).execute(
        "SELECT id, texte, port FROM affirmations WHERE analyse_id=2").fetchall()
    for i, texte, port in lignes:
        champs = {"statut": "confirme", "justification": "Vérifié dans le test"}
        if "8.0.21" in texte:
            champs.update(statut="incorrect", type_erreur="version", corr_version="MySQL 5.7.33")
        elif port == 8443:
            champs.update(statut="incorrect", type_erreur="hallucination")
        poster(charge, f"/decision/{i}", validateur="Ayoub LAAFAR", **champs)
    for uid in ("OBS-0008", "OBS-0013"):
        poster(charge, "/omission/2", uid=uid, validateur="Kaoutar MENACERA")
    poster(charge, "/duree/2", minutes="8")
    c = bench(charge)["C"]
    assert c["mesure"]["precision"] == c["mesure"]["rappel"] == 1
    assert c["duree_s"] == 600 and c["gain"] == pytest.approx(0.5)
    assert c["qualite"]["hallucinations"] == 1 and c["qualite"]["omissions_ajoutees"] == 2


def test_decision_sans_justification_refusee(charge):
    page = poster(charge, "/decision/14", statut="confirme", justification="", validateur="Ayoub LAAFAR")
    assert "justification est obligatoire" in page


def test_historique_non_modifiable(charge, app):
    import sqlite3
    poster(charge, "/decision/14", statut="confirme", justification="Vérifié", validateur="Ayoub LAAFAR")
    db = sqlite3.connect(app.config["BASE"])
    for requete in ("UPDATE decisions SET statut='incorrect'", "DELETE FROM decisions"):
        with pytest.raises(sqlite3.IntegrityError):
            db.execute(requete)


def test_paquet_ia_ne_contient_aucune_donnee_exclue(charge):
    page = charge.get("/echanges").get_data(as_text=True)
    paquet = page.split('id="paquet"')[1].split("</textarea>")[0]
    assert "OBS-0001" in paquet
    for interdit in ("203.0.113", "198.51.100", "exemple.invalid", "DMZ", "SYNTHETIQUES"):
        assert interdit not in paquet


def importer_labo(app, dossier, ip):
    from akarte.db import get_db
    with app.app_context():
        jeu = get_db().execute("SELECT * FROM jeux WHERE origine='laboratoire'").fetchone()
        return importer_nmap(get_db(), jeu, "x.xml", xml(ip), app.config["PERIMETRE"], dossier)


def test_perimetre_du_laboratoire(app, tmp_path):
    with pytest.raises(ErreurImport, match="hors du périmètre"):
        importer_labo(app, tmp_path / "p", "8.8.8.8")
    assert importer_labo(app, tmp_path / "p", "10.6.6.12")["nouvelles"] == 1


def test_xml_dangereux_ou_etranger_refuse():
    with pytest.raises(ErreurImport):
        lire_nmap(b'<!DOCTYPE x [<!ENTITY a "b">]><nmaprun>&a;</nmaprun>')
    with pytest.raises(ErreurImport):
        lire_nmap(b"<html/>")
    with pytest.raises(ErreurImport):
        lire_nmap(b"<nmaprun><host>")


def test_formulaire_sans_jeton_refuse(client):
    assert client.post("/jeu", data={"jeu": 2}).status_code == 400


def test_reponse_ia_entouree_de_texte():
    brut = 'Voici :\n```json\n{"affirmations":[{"texte":"t","nature":"hypothese"}]}\n```'
    assert len(lire_affirmations(brut)) == 1
    with pytest.raises(ErreurImport):
        lire_affirmations("pas de json")


def test_versions():
    assert versions_compatibles("Apache 2.4", "Apache httpd 2.4.38")
    assert not versions_compatibles("Apache 2.4.39", "Apache httpd 2.4.38")
    assert not versions_compatibles("2.4.3", "2.4.38")
    assert not versions_compatibles("5.0", None)


def test_mesure_impossible_vaut_none():
    assert evaluer([], []) is None


def test_toutes_les_pages_avec_et_sans_donnees(client, charge):
    for jeu in ("1", "2"):
        poster(client, "/jeu", jeu=jeu)
        for page in ("/", "/inventaire", "/carte", "/validation", "/benchmark", "/echanges"):
            assert client.get(page).status_code == 200


@pytest.mark.parametrize("exclue", ["10.6.6.14", "10.5.5.11", "10.6.6.23", "10.5.5.14", "192.168.0.1"])
def test_configuration_livree_respecte_les_exclusions_du_d0(exclue):
    from akarte.collecte import trouver_segment
    config = json.loads((DONNEES.parent.parent / "config" / "perimetre.json").read_text(encoding="utf-8"))
    assert trouver_segment(exclue, config["laboratoire"]) is None
    assert trouver_segment("10.6.6.13", config["laboratoire"])["nom"] == "WebSploit"


def test_inventaire_humain_en_csv(charge):
    import io
    contenu = "hote;port;proto;service;version\r\n203.0.113.10;80;tcp;http;Apache 2.4.38\r\n;;;;\r\n".encode("cp1252")
    page = poster(charge, "/importer/analyse", fichier=(io.BytesIO(contenu), "a.csv"), approche="A",
                  analyste="Synthétique", minutes="5")
    assert "Analyse A importée : 1 affirmations" in page
    derniere = [x for x in charge.get("/export/benchmark").get_json()["resultats"] if x["approche"] == "A"][-1]
    assert derniere["mesure"]["exactes"] == 1 and derniere["mesure"]["incorrectes"] == 0


def test_priorites_comparees_a_la_reference(charge):
    r = bench(charge)
    assert r["A"]["mesure"]["accord_priorite"] == 1
    assert r["B"]["mesure"]["accord_priorite"] == pytest.approx(10 / 11)


def test_base_ancienne_mise_a_jour(tmp_path):
    import sqlite3
    create_app(tmp_path, copy.deepcopy(PERIMETRE))
    db = sqlite3.connect(tmp_path / "akarte.db")
    db.execute("ALTER TABLE reference DROP COLUMN priorite")
    db.commit()
    db.close()
    create_app(tmp_path, copy.deepcopy(PERIMETRE))
    colonnes = [c[1] for c in sqlite3.connect(tmp_path / "akarte.db").execute("PRAGMA table_info(reference)")]
    assert "priorite" in colonnes


def test_format_reel_de_nmap():
    contenu = b"""<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap" args="nmap -sV" start="1798000000">
<hosthint><status state="up"/><address addr="10.0.0.9" addrtype="ipv4"/></hosthint>
<host starttime="1"><status state="up"/><address addr="172.17.0.2" addrtype="ipv4"/><address addr="02:42:AC:11:00:02" addrtype="mac"/>
<hostnames><hostname name="metasploitable.vm" type="PTR"/></hostnames>
<ports><extraports state="closed" count="1000"/>
<port protocol="tcp" portid="3306"><state state="open"/><service name="mysql" product="MySQL" version="5.0.51a-3ubuntu5"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl"/></port>
</ports></host><runstats><hosts up="1" down="0" total="1"/></runstats></nmaprun>"""
    hotes = lire_nmap(contenu).hotes
    assert [h["ip"] for h in hotes] == ["172.17.0.2"]
    assert [(p["port"], p["ligne"], p["service"]) for p in hotes[0]["ports"]] == [(3306, 6, "mysql"), (443, 7, "https")]


def test_versions_reelles():
    assert versions_compatibles("MySQL 5.0.51", "MySQL 5.0.51a-3ubuntu5")
    assert versions_compatibles("8.3.7", "PostgreSQL DB 8.3.0 - 8.3.7")
    assert versions_compatibles("Samba", "Samba smbd 3.X - 4.X")


def test_hote_recopie_avec_son_titre(charge):
    import io
    contenu = "\ufeffhote;port;proto;service;version;priorite\r\nHôte H01 (zone Z1);22;tcp ;ssh;OpenSSH 8.4p1;elevee\r\nHôte H02 (zone Z1);21;tcp;ftp; ;moyenne\r\n"
    poster(charge, "/importer/analyse", fichier=(io.BytesIO(contenu.encode()), "a.csv"), approche="A",
           analyste="Synthétique", minutes="7,45")
    m = [x for x in charge.get("/export/benchmark").get_json()["resultats"] if x["approche"] == "A"][-1]
    assert m["mesure"]["exactes"] == 2 and m["mesure"]["incorrectes"] == 0 and m["duree_s"] == pytest.approx(447)
    entete = charge.get("/export/donnees").headers["Content-Disposition"]
    assert "donnees_d_monstration_synth_tique.txt" in entete or ".txt" in entete


def test_interpretation_sur_plusieurs_hotes():
    from akarte.ia import controler
    obs = [{"uid": "OBS-0001", "alias": "H01", "port": 80, "proto": "tcp", "service": "http", "produit": None, "version": None}]
    a = {"references_citees": '["OBS-0001"]', "port": 80, "hote": None, "proto": "tcp", "service": "http",
         "version": None, "nature": "interpretation"}
    assert controler(a, obs)[0] == "a_juger"
    assert controler(dict(a, nature="observation"), obs)[0] == "sans_preuve"


def test_comparaison_service_par_service(charge):
    page = charge.get("/benchmark").get_data(as_text=True)
    assert "Priorités service par service" in page and "10 sur 11" in page
    # Aucune révision n'est affichée pour un jeu qui n'en a pas.
    assert "avant et après révision" not in page


def test_accord_avant_et_apres_revision(charge, app):
    """Une révision documentée change l'accord affiché « avant », jamais la référence figée."""
    import sqlite3
    base = sqlite3.connect(app.config["BASE"])
    base.execute("UPDATE jeux SET origine='laboratoire' WHERE id=1")
    nom, = base.execute("SELECT nom FROM jeux WHERE id=1").fetchone()
    hote, port, proto, finale = base.execute(
        "SELECT hote,port,proto,priorite FROM reference WHERE jeu_id=1 ORDER BY id").fetchone()
    base.commit()
    initiale = "faible" if finale != "faible" else "elevee"
    app.config["REVISIONS"] = {"jeux": {nom: {f"{hote}:{port}/{proto}": initiale}}}
    page = charge.get("/benchmark").get_data(as_text=True)
    assert "avant et après révision" in page
    n = bench(charge)["A"]["mesure"]["priorites_comparees"]   # services que A a trouvés
    assert f"{n - 1} sur {n}" in page and f"{n} sur {n}" in page
    assert base.execute("SELECT priorite FROM reference WHERE jeu_id=1 ORDER BY id").fetchone()[0] == finale


def test_filtres_et_acces_clavier_presents(charge):
    inventaire = charge.get("/inventaire").get_data(as_text=True)
    carte = charge.get("/carte").get_data(as_text=True)
    assert 'data-critere="niveau"' in inventaire and 'data-segment="DMZ"' in inventaire
    assert 'id="graphe" tabindex="0"' in carte and 'id="segment"' in carte
