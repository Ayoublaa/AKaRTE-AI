"""Échanges avec l'IA : paquet anonymisé, lecture des affirmations, contrôle des preuves."""
import csv
import hashlib
import io
import json
import re

from .collecte import ErreurImport
from .db import maintenant

PRIORITES = ("elevee", "moyenne", "faible")
# Noms équivalents : ils ne comptent pas comme une erreur de service.
EQUIVALENTS = {"smb": "netbios-ssn", "samba": "netbios-ssn", "microsoft-ds": "netbios-ssn",
               "ssl/http": "https", "dns": "domain", "postgres": "postgresql", "ajp": "ajp13",
               "rpc": "rpcbind", "x": "x11"}
NATURES = ("observation", "interpretation", "hypothese")
EXCLUS = [
    ("Adresses IP", "Remplacées par des alias (H01, H02). La correspondance reste locale."),
    ("Noms d'hôtes", "Ils révèlent le rôle ou le produit installé."),
    ("Adresses MAC", "Identifiants matériels, inutiles à la synthèse."),
    ("Noms des segments", "Remplacés par Z1, Z2 : ils décrivent l'organisation du réseau."),
    ("Commande de scan et chemins", "Ils révèlent l'environnement et l'utilisateur."),
    ("Profil d'entreprise", "Non nécessaire à l'analyse des services."),
]


def donnees_anonymisees(observations):
    """Même texte pour l'humain (A) et pour l'IA (B) : la comparaison porte sur les mêmes données."""
    zones, lignes, hote = {}, [], None
    for o in observations:
        zones.setdefault(o["segment"], f"Z{len(zones) + 1}")
        if o["alias"] != hote:
            hote = o["alias"]
            lignes += ["", f"Hôte {hote} (zone {zones[o['segment']]})",
                       f"{'REFERENCE':<11}{'PORT':<11}{'SERVICE':<16}VERSION"]
        version = " ".join(x for x in (o["produit"], o["version"]) if x)
        port = f"{o['port']}/{o['proto']}"
        lignes.append(f"{o['uid']:<11}{port:<11}{o['service'] or '?':<16}{version}".rstrip())
    return "\n".join(lignes).strip() + "\n"


def _texte(valeur):
    return str(valeur).strip() if valeur not in (None, "") else None


def lire_affirmations(brut):
    """Accepte le JSON seul ou entouré de texte, comme le renvoie souvent un LLM."""
    debut, fin = brut.find("{"), brut.rfind("}")
    if debut < 0 or fin < debut:
        raise ErreurImport("Aucun objet JSON trouvé dans la réponse.")
    try:
        liste = json.loads(brut[debut:fin + 1])["affirmations"]
        assert isinstance(liste, list)
    except (json.JSONDecodeError, KeyError, AssertionError) as e:
        raise ErreurImport(f"JSON invalide ou liste « affirmations » absente : {e}") from e
    resultat = []
    for i, a in enumerate(liste, 1):
        if not isinstance(a, dict) or not _texte(a.get("texte")):
            raise ErreurImport(f"Affirmation n° {i} : champ « texte » manquant.")
        if a.get("nature") not in NATURES:
            raise ErreurImport(f"Affirmation n° {i} : nature attendue parmi {', '.join(NATURES)}.")
        port = a.get("port")
        if port not in (None, ""):
            try:
                port = int(port)
            except (TypeError, ValueError) as e:
                raise ErreurImport(f"Affirmation n° {i} : port invalide.") from e
        else:
            port = None
        preuves = a.get("preuves") or []
        if not isinstance(preuves, list):
            raise ErreurImport(f"Affirmation n° {i} : « preuves » doit être une liste.")
        priorite = (_texte(a.get("priorite")) or "").lower().replace("é", "e") or None
        if priorite not in (None, *PRIORITES):
            raise ErreurImport(f"Affirmation n° {i} : priorité attendue parmi {', '.join(PRIORITES)}.")
        resultat.append({
            "priorite": priorite if a["nature"] == "observation" else None,
            "texte": _texte(a["texte"]), "nature": a["nature"], "hote": _texte(a.get("hote")),
            "port": port, "proto": (_texte(a.get("proto")) or "tcp").lower() if port else None,
            "service": _texte(a.get("service")), "version": _texte(a.get("version")),
            "preuves": [str(p) for p in preuves]})
    if not resultat:
        raise ErreurImport("La liste d'affirmations est vide.")
    return resultat


def lire_inventaire_csv(contenu):
    """Inventaire humain : colonnes hote;port;proto;service;version (séparateur ; ou ,)."""
    try:
        texte = contenu.decode("utf-8-sig")
    except UnicodeDecodeError:
        texte = contenu.decode("cp1252")  # enregistrement par défaut d'Excel
    entete = texte.splitlines()[0] if texte.strip() else ""
    lignes = csv.DictReader(io.StringIO(texte), delimiter=";" if ";" in entete else ",")
    champs = [(c or "").strip().lower() for c in lignes.fieldnames or []]
    if not {"hote", "port"} <= set(champs):
        raise ErreurImport("Le CSV doit contenir au moins les colonnes hote et port.")
    lignes.fieldnames = champs
    liste = []
    for n, ligne in enumerate(lignes, 2):
        v = {c: (ligne.get(c) or "").strip() for c in ("hote", "port", "proto", "service", "version", "priorite")}
        if not any(v.values()):
            continue
        if not v["hote"] or not v["port"].isdigit():
            raise ErreurImport(f"Ligne {n} du CSV : hôte ou port invalide.")
        service = v["service"] or "service non identifié"
        liste.append(dict(v, nature="observation", preuves=[],
                          texte=f"{v['hote']} expose {service} sur le port {v['port']}."))
    return json.dumps({"affirmations": liste}, ensure_ascii=False)


def remplacer_ip_par_alias(db, jeu, elements):
    alias = dict(db.execute("SELECT ip, alias FROM actifs WHERE jeu_id=?", (jeu["id"],)).fetchall())
    for e in elements:
        hote = alias.get(e["hote"], e["hote"])
        cite = re.search(r"\bH\d{2,}\b", hote or "")  # « Hôte H01 (zone Z1) » désigne H01
        e["hote"] = cite.group(0) if cite else hote
    return elements


def importer_analyse(db, jeu, approche, analyste, modele, prompt, duree_s, brut):
    affirmations = remplacer_ip_par_alias(db, jeu, lire_affirmations(brut))
    empreinte = hashlib.sha256(brut.encode()).hexdigest()
    if db.execute("SELECT 1 FROM analyses WHERE jeu_id=? AND approche=? AND sha256=?",
                  (jeu["id"], approche, empreinte)).fetchone():
        raise ErreurImport("Cette analyse a déjà été importée.")
    with db:
        analyse = db.execute(
            "INSERT INTO analyses (jeu_id,approche,analyste,modele,prompt,duree_s,brut,sha256,"
            "importe_le) VALUES (?,?,?,?,?,?,?,?,?)",
            (jeu["id"], approche, analyste, modele, prompt, duree_s, brut, empreinte,
             maintenant())).lastrowid
        for a in affirmations:
            ajouter_affirmation(db, analyse, a)
    return len(affirmations)


def ajouter_affirmation(db, analyse_id, a, origine="analyse"):
    return db.execute(
        "INSERT INTO affirmations (analyse_id,origine,texte,nature,hote,port,proto,service,"
        "version,priorite,references_citees) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (analyse_id, origine, a["texte"], a["nature"], a["hote"], a["port"], a["proto"],
         a["service"], a["version"], a.get("priorite"), json.dumps(a.get("preuves", [])))).lastrowid


def normaliser_service(service):
    nom = (service or "").strip().lower().rstrip("?")
    return EQUIVALENTS.get(nom, nom)


def services_compatibles(a, b):
    a, b = normaliser_service(a), normaliser_service(b)
    return not a or not b or a == b


def numeros(version):
    """Numéros présents : « PostgreSQL 8.3.0 - 8.3.7 » -> ['8.3.0', '8.3.7']."""
    return [n.lower() for n in re.findall(r"\d+(?:\.\d+)+(?:[a-z]+\d*)?", version or "", re.I)]


def versions_compatibles(affirmee, connue):
    """« 5.0.51 » convient pour « 5.0.51a », mais « 2.4.3 » ne convient pas pour « 2.4.38 »."""
    if not numeros(affirmee):
        return True
    return any(c == a or (c.startswith(a) and not c[len(a)].isdigit())
               for a in numeros(affirmee) for c in numeros(connue))


def controler(a, observations):
    """Contrôle automatique et déterministe. Il SIGNALE, il ne décide jamais."""
    par_uid = {o["uid"]: o for o in observations}
    citees = json.loads(a["references_citees"])
    inconnues = [u for u in citees if u not in par_uid]
    if inconnues:
        return "sans_preuve", "Référence inexistante : " + ", ".join(inconnues)
    if a["port"] is None:
        if a["hote"] and a["hote"] not in {o["alias"] for o in observations}:
            return "sans_preuve", f"Hôte {a['hote']} absent des données."
        if citees:
            return "a_juger", "Références existantes ; le raisonnement reste à juger."
        return "sans_preuve", "Aucune référence citée."
    if not a["hote"] and a["nature"] != "observation" and citees:  # porte sur plusieurs hôtes
        return "a_juger", "Références existantes ; le raisonnement reste à juger."
    obs = next((o for o in observations if (o["alias"], o["port"], o["proto"]) ==
                (a["hote"], a["port"], a["proto"])), None)
    if obs is None:
        return "sans_preuve", f"Port {a['port']}/{a['proto']} jamais observé sur {a['hote'] or '?'}."
    if not services_compatibles(a["service"], obs["service"]):
        return "contredite", f"Service observé : {obs['service']}, affirmé : {a['service']}."
    if numeros(a["version"]):
        connue = " ".join(x for x in (obs["produit"], obs["version"]) if x)
        if not numeros(connue):
            return "sans_preuve", "Version affirmée, mais absente des données."
        if not versions_compatibles(a["version"], connue):
            return "contredite", f"Version observée : {connue}, affirmée : {a['version']}."
    if citees and obs["uid"] not in citees:
        return "contredite", f"La référence citée ne correspond pas ; preuve attendue : {obs['uid']}."
    if a["nature"] != "observation":
        return "a_juger", "Faits de base retrouvés ; le raisonnement reste à juger."
    return "appuyee", f"Retrouvée dans {obs['uid']}."
