"""Pages de l'application."""
import csv
import hashlib
import io
import json
import re
from pathlib import Path

from flask import (Blueprint, Response, abort, current_app, flash, redirect, render_template,
                   request, session, url_for)

from . import collecte, ia, metriques
from .db import get_db, maintenant
from .priorisation import prioriser

bp = Blueprint("vues", __name__)

STATUTS = {"confirme": "Confirmé", "incorrect": "Incorrect", "incomplet": "Incomplet",
           "non_verifiable": "Non vérifiable", "en_attente": "En attente"}
CONTROLES = {"appuyee": "Preuve retrouvée", "contredite": "Contredite par les données",
             "sans_preuve": "Sans preuve", "a_juger": "À juger"}
NATURES = {"observation": "Observation", "interpretation": "Interprétation",
           "hypothese": "Hypothèse"}
ERREURS = {"": "Aucune", "hallucination": "Hallucination (élément inexistant)",
           "version": "Version ou service erroné", "reference": "Mauvaise référence citée",
           "exageration": "Interprétation abusive", "autre": "Autre"}
APPROCHES = {"A": "analyse classique", "B": "IA brute", "C": "IA validée"}
NIVEAUX = {"elevee": "Élevée", "moyenne": "Moyenne", "faible": "Faible"}


# ---------------------------------------------------------------- données
def jeu_courant():
    db = get_db()
    jeu = db.execute("SELECT * FROM jeux WHERE id=?", (session.get("jeu", 1),)).fetchone()
    return jeu or db.execute("SELECT * FROM jeux ORDER BY id").fetchone()


def observations(jeu):
    lignes = get_db().execute(
        "SELECT o.*, a.alias, a.ip, a.nom, a.segment, a.exposition, COUNT(p.id) AS nb_preuves "
        "FROM observations o JOIN actifs a ON a.id=o.actif_id JOIN preuves p ON p.observation_id=o.id "
        "WHERE a.jeu_id=? GROUP BY o.id ORDER BY a.id, o.port", (jeu["id"],)).fetchall()
    resultat = []
    for ligne in lignes:
        o = dict(ligne, uid=f"OBS-{ligne['id']:04d}")
        o.update(prioriser(o, current_app.config["REGLES"]))
        resultat.append(o)
    return resultat


def affirmations(analyse_id, obs):
    db = get_db()
    resultat = []
    for ligne in db.execute("SELECT * FROM affirmations WHERE analyse_id=? ORDER BY id", (analyse_id,)):
        a = dict(ligne, uid=f"AFF-{ligne['id']:04d}", citees=json.loads(ligne["references_citees"]))
        a["historique"] = [dict(d, correction=json.loads(d["correction"])) for d in db.execute(
            "SELECT * FROM decisions WHERE affirmation_id=? ORDER BY id DESC", (ligne["id"],))]
        derniere = a["historique"][0] if a["historique"] else None
        a["statut"] = derniere["statut"] if derniere else "en_attente"
        a["type_erreur"] = derniere["type_erreur"] if derniere else None
        a["correction"] = derniere["correction"] if derniere else {}
        a["controle"], a["controle_detail"] = ia.controler(ligne, obs)
        resultat.append(a)
    return resultat


def analyses(jeu, approche=None):
    return get_db().execute(
        "SELECT * FROM analyses WHERE jeu_id=? AND (? IS NULL OR approche=?) ORDER BY id DESC",
        (jeu["id"], approche, approche)).fetchall()


@bp.app_context_processor
def contexte():
    return {"jeu": jeu_courant(), "jeux": get_db().execute("SELECT * FROM jeux ORDER BY id").fetchall(),
            "STATUTS": STATUTS, "CONTROLES": CONTROLES, "NATURES": NATURES, "ERREURS": ERREURS,
            "NIVEAUX": NIVEAUX, "APPROCHES": APPROCHES, "VALIDATEURS": current_app.config["VALIDATEURS"]}


@bp.app_template_filter("date")
def filtre_date(valeur):
    return f"{valeur[8:10]}/{valeur[5:7]}/{valeur[:4]} {valeur[11:16]} UTC" if valeur else "inconnue"


@bp.app_template_filter("pct")
def filtre_pct(valeur):
    return "non calculable" if valeur is None else f"{valeur * 100:.1f} %".replace(".", ",")


@bp.app_template_filter("duree")
def filtre_duree(valeur):
    if valeur is None:
        return "non mesurée"
    m, s = divmod(round(valeur), 60)
    return f"{m} min {s:02d} s"


# ---------------------------------------------------------------- pages
@bp.post("/jeu")
def changer_jeu():
    session["jeu"] = request.form.get("jeu", type=int)
    return redirect(url_for("vues.accueil"))


@bp.get("/")
def accueil():
    jeu, db = jeu_courant(), get_db()
    obs = observations(jeu)
    toutes = [a for an in analyses(jeu, "B") for a in affirmations(an["id"], obs)]
    return render_template(
        "accueil.html", obs=obs, nb_actifs=len({o["alias"] for o in obs}),
        nb_preuves=sum(o["nb_preuves"] for o in obs),
        niveaux={n: sum(o["niveau"] == n for o in obs) for n in NIVEAUX},
        statuts={s: sum(a["statut"] == s for a in toutes) for s in STATUTS}, nb_aff=len(toutes),
        priorites=sorted(obs, key=lambda o: (-o["score"], o["id"]))[:6],
        sources=db.execute("SELECT * FROM sources WHERE jeu_id=? ORDER BY id DESC", (jeu["id"],)).fetchall())


@bp.get("/inventaire")
def inventaire():
    jeu = jeu_courant()
    obs = sorted(observations(jeu), key=lambda o: (-o["score"], o["id"]))
    profil = get_db().execute(
        "SELECT e.* FROM elements_profil e JOIN sources s ON s.id=e.source_id WHERE s.jeu_id=?",
        (jeu["id"],)).fetchall()
    return render_template("inventaire.html", obs=obs, profil=profil,
                           segments=sorted({o["segment"] for o in obs}))


@bp.get("/carte")
def carte():
    obs = observations(jeu_courant())
    champs = ("uid", "alias", "ip", "nom", "segment", "exposition", "port", "proto", "service",
              "produit", "version", "niveau", "score", "justification", "recommandation")
    return render_template("carte.html", obs=obs, segments=sorted({o["segment"] for o in obs}),
                           niveaux={n: sum(o["niveau"] == n for o in obs) for n in NIVEAUX}, donnees=[{c: o[c] for c in champs} for o in obs])


@bp.get("/preuve/<int:obs_id>")
def preuve(obs_id):
    obs = next((o for o in observations(jeu_courant()) if o["id"] == obs_id), None) or abort(404)
    preuves = []
    for p in get_db().execute(
            "SELECT p.*, s.nom, s.sha256, s.collecte_le, s.commande FROM preuves p "
            "JOIN sources s ON s.id=p.source_id WHERE p.observation_id=? ORDER BY p.id", (obs_id,)):
        fichier = Path(current_app.config["PREUVES"]) / p["sha256"]
        contenu = fichier.read_bytes() if fichier.exists() else b""
        lignes = contenu.decode("utf-8", "replace").splitlines()
        debut = max(p["ligne"] - 3, 0)
        preuves.append(dict(p, integre=hashlib.sha256(contenu).hexdigest() == p["sha256"],
                            extrait=[(n, t, n == p["ligne"]) for n, t in
                                     enumerate(lignes[debut:p["ligne"] + 2], debut + 1)]))
    return render_template("preuve.html", o=obs, preuves=preuves)


@bp.get("/validation")
def validation():
    jeu = jeu_courant()
    obs, liste = observations(jeu), analyses(jeu, "B")
    analyse = next((a for a in liste if a["id"] == request.args.get("analyse", type=int)),
                   liste[0] if liste else None)
    toutes = affirmations(analyse["id"], obs) if analyse else []
    filtres = {f: request.args.get(f, "") for f in ("statut", "controle", "nature")}
    visibles = [a for a in toutes if all(not v or a[f] == v for f, v in filtres.items())]
    return render_template(
        "validation.html", analyse=analyse, analyses=liste, affs=visibles, total=len(toutes),
        filtres=filtres, statuts={s: sum(a["statut"] == s for a in toutes) for s in STATUTS},
        obs_par_uid={o["uid"]: o for o in obs})


@bp.post("/decision/<int:aff_id>")
def decider(aff_id):
    db, f = get_db(), request.form
    aff = db.execute("SELECT af.*, an.jeu_id FROM affirmations af JOIN analyses an "
                     "ON an.id=af.analyse_id WHERE af.id=?", (aff_id,)).fetchone() or abort(404)
    retour = redirect(url_for("vues.validation", analyse=aff["analyse_id"],
                              **{c: f[f"f_{c}"] for c in ("statut", "controle", "nature")
                                 if f.get(f"f_{c}")}) + f"#a{aff_id}")
    statut, justification = f.get("statut"), f.get("justification", "").strip()
    if statut not in STATUTS or f.get("validateur") not in current_app.config["VALIDATEURS"]:
        flash("Choisissez un statut et un validateur.", "erreur")
        return retour
    if len(justification) < 5:
        flash("La justification est obligatoire : c'est elle qui rend la décision vérifiable.", "erreur")
        return retour
    correction = {}
    for champ in ("hote", "port", "service", "version", "priorite"):
        valeur = f.get(f"corr_{champ}", "").strip()
        if valeur:
            if champ == "port":
                if not valeur.isdigit():
                    flash("Le port corrigé doit être un nombre.", "erreur")
                    return retour
                valeur = int(valeur)
            if champ == "priorite" and valeur not in NIVEAUX:
                flash("Priorité corrigée inconnue.", "erreur")
                return retour
            correction[champ] = valeur
    if correction and statut not in ("incorrect", "incomplet"):
        flash("Une correction demande le statut Incorrect ou Incomplet.", "erreur")
        return retour
    with db:
        db.execute("INSERT INTO decisions (affirmation_id,statut,type_erreur,justification,"
                   "correction,validateur,decide_le) VALUES (?,?,?,?,?,?,?)",
                   (aff_id, statut, f.get("type_erreur") if f.get("type_erreur") in ERREURS else None,
                    justification, json.dumps(correction), f["validateur"], maintenant()))
    flash(f"Décision enregistrée pour AFF-{aff_id:04d}.", "ok")
    return retour


@bp.post("/omission/<int:analyse_id>")
def omission(analyse_id):
    """Un humain ajoute un service observé que l'IA a oublié."""
    jeu, db = jeu_courant(), get_db()
    if not any(a["id"] == analyse_id for a in analyses(jeu, "B")):
        abort(404)
    obs = observations(jeu)
    o = next((x for x in obs if x["uid"] == request.form.get("uid", "").strip().upper()), None)
    validateur = request.form.get("validateur")
    if o is None or validateur not in current_app.config["VALIDATEURS"]:
        flash("Indiquez une observation existante (exemple : OBS-0004) et un validateur.", "erreur")
    elif any((a["hote"], a["port"], a["proto"]) == (o["alias"], o["port"], o["proto"])
             and a["nature"] == "observation" for a in affirmations(analyse_id, obs)):
        flash("Cette observation est déjà couverte par une affirmation.", "erreur")
    else:
        version = " ".join(x for x in (o["produit"], o["version"]) if x) or None
        with db:
            aff = ia.ajouter_affirmation(db, analyse_id, {
                "texte": f"Omission ajoutée : {o['service'] or 'service inconnu'} sur {o['alias']}, "
                         f"port {o['port']}/{o['proto']}.",
                "nature": "observation", "hote": o["alias"], "port": o["port"], "proto": o["proto"],
                "service": o["service"], "version": version, "preuves": [o["uid"]],
                "priorite": request.form.get("priorite") if request.form.get("priorite") in NIVEAUX else None}, "ajout_humain")
            db.execute("INSERT INTO decisions (affirmation_id,statut,justification,validateur,decide_le)"
                       " VALUES (?,?,?,?,?)", (aff, "confirme", f"Présente dans {o['uid']}, oubliée "
                                               "par l'IA.", validateur, maintenant()))
        flash(f"Omission {o['uid']} ajoutée.", "ok")
    return redirect(url_for("vues.validation", analyse=analyse_id))


@bp.post("/duree/<int:analyse_id>")
def duree_validation(analyse_id):
    minutes = _nombre(request.form.get("minutes"))
    if minutes is None or minutes <= 0:
        flash("Indiquez une durée en minutes, mesurée au chronomètre.", "erreur")
    else:
        with get_db() as db:
            db.execute("UPDATE analyses SET duree_validation_s=? WHERE id=? AND jeu_id=?",
                       (minutes * 60, analyse_id, jeu_courant()["id"]))
        flash("Durée de validation enregistrée.", "ok")
    return redirect(url_for("vues.validation", analyse=analyse_id))


def resultats(jeu):
    """Une ligne par mesure disponible, avec la raison si elle manque."""
    db, obs = get_db(), observations(jeu)
    ref = db.execute("SELECT * FROM reference WHERE jeu_id=?", (jeu["id"],)).fetchall()
    lignes = []
    for an in reversed(analyses(jeu)):
        affs = affirmations(an["id"], obs)
        mesure = metriques.evaluer(metriques.elements_bruts(affs), ref)
        lignes.append({"approche": an["approche"], "analyse": an["id"], "analyste": an["analyste"],
                       "modele": an["modele"], "duree_s": an["duree_s"], "mesure": mesure,
                       "raison": None if ref else "Référence humaine non importée."})
        if an["approche"] != "B":
            continue
        attente = sum(a["statut"] == "en_attente" for a in affs)
        total = (an["duree_s"] + an["duree_validation_s"]
                 if an["duree_s"] is not None and an["duree_validation_s"] is not None else None)
        lignes.append({
            "approche": "C", "analyse": an["id"], "analyste": "IA + validation humaine",
            "modele": an["modele"], "duree_s": total,
            "mesure": None if attente else metriques.evaluer(metriques.elements_valides(affs), ref),
            "raison": f"{attente} affirmation(s) en attente de décision." if attente
            else None if ref else "Référence humaine non importée.",
            "qualite": _qualite(affs)})
    a = next((x["duree_s"] for x in lignes if x["approche"] == "A" and x["duree_s"]), None)
    for x in lignes:
        x["gain"] = metriques.gain(a, x["duree_s"]) if x["approche"] != "A" else None
    return lignes, len(ref)


def _qualite(affs):
    """Bilan sur les affirmations de l'IA, hors ajouts humains."""
    de_ia = [a for a in affs if a["origine"] == "analyse"]
    decidees = [a for a in de_ia if a["statut"] != "en_attente"]
    corrigees = sum(a["statut"] in ("incorrect", "incomplet") for a in decidees)
    return {"total": len(de_ia), "decidees": len(decidees),
            "hallucinations": sum(a["type_erreur"] == "hallucination" for a in decidees),
            "incorrectes": sum(a["statut"] == "incorrect" for a in decidees),
            "non_verifiables": sum(a["statut"] == "non_verifiable" for a in decidees),
            "omissions_ajoutees": len(affs) - len(de_ia),
            "taux_correction": corrigees / len(decidees) if decidees else None}


def comparaison(jeu):
    """Priorité de A, B et C face à la référence, service par service, et accord avant révision."""
    ref = [dict(r) for r in get_db().execute(
        "SELECT * FROM reference WHERE jeu_id=? ORDER BY id", (jeu["id"],))]
    a, b = next(iter(analyses(jeu, "A")), None), next(iter(analyses(jeu, "B")), None)
    if not any(r["priorite"] for r in ref) or not a or not b:
        return None
    obs = observations(jeu)
    affs_b = affirmations(b["id"], obs)
    elements = {"A": metriques.elements_bruts(affirmations(a["id"], obs)),
                "B": metriques.elements_bruts(affs_b)}
    if all(x["statut"] != "en_attente" for x in affs_b):
        elements["C"] = metriques.elements_valides(affs_b)
    priorites = {ap: {(e["hote"], e["port"], e["proto"]): e["priorite"] for e in liste}
                 for ap, liste in elements.items()}
    initiales = current_app.config["REVISIONS"]["jeux"].get(jeu["nom"], {}) \
        if jeu["origine"] == "laboratoire" else {}
    ids = {(o["alias"], o["port"], o["proto"]): o["id"] for o in obs}
    avant, services = [], []
    for r in ref:
        cle = (r["hote"], r["port"], r["proto"])
        initiale = initiales.get(f"{cle[0]}:{cle[1]}/{cle[2]}", r["priorite"])
        avant.append(dict(r, priorite=initiale))
        services.append({"cle": cle, "service": r["service"], "obs_id": ids.get(cle),
                         "reference": r["priorite"], "revisee": initiale != r["priorite"], "initiale": initiale,
                         "donnees": {ap: priorites[ap].get(cle) for ap in priorites}})

    def accord(liste, reference):
        m = metriques.evaluer(liste, reference)
        return {"n": m["priorites_comparees"], "taux": m["accord_priorite"],
                "k": round((m["accord_priorite"] or 0) * m["priorites_comparees"])}
    return {"services": services, "revisions": len(initiales),
            "accords": {ap: {"avant": accord(liste, avant), "apres": accord(liste, ref)}
                        for ap, liste in elements.items()}}


@bp.get("/benchmark")
def benchmark():
    comp = comparaison(jeu_courant())
    lignes, nb_ref = resultats(jeu_courant())
    graphe = [{"nom": f"{x['approche']} · {APPROCHES[x['approche']]}", "approche": x["approche"],
               "precision": x["mesure"]["precision"], "rappel": x["mesure"]["rappel"],
               "f1": x["mesure"]["f1"], "accord": x["mesure"]["accord_priorite"]} for x in lignes if x["mesure"]]
    return render_template("benchmark.html", lignes=lignes, nb_ref=nb_ref, graphe=graphe, comp=comp)


# ---------------------------------------------------------------- échanges de fichiers
def _nombre(texte):
    try:
        return float(str(texte).replace(",", "."))
    except (TypeError, ValueError):
        return None


@bp.get("/echanges")
def echanges():
    obs = observations(jeu_courant())
    paquet = ia.donnees_anonymisees(obs) if obs else ""
    return render_template("echanges.html", obs=obs, prompt=current_app.config["PROMPT"] + paquet,
                           exclus=ia.EXCLUS)


@bp.post("/importer/<genre>")
def importer(genre):
    db, jeu, cfg, f = get_db(), jeu_courant(), current_app.config, request.form
    envoi = request.files.get("fichier")
    contenu = envoi.read() if envoi else b""
    try:
        if genre in ("nmap", "profil", "reference") and not contenu:
            raise collecte.ErreurImport("Choisissez un fichier.")
        if genre == "nmap":
            b = collecte.importer_nmap(db, jeu, envoi.filename, contenu, cfg["PERIMETRE"], cfg["PREUVES"])
            flash(f"Scan importé : {b['nouvelles']} nouvelles observations, {b['dedupliquees']} "
                  f"dédupliquées, {b['conflits']} en conflit, {b['ignores']} ports non ouverts ignorés.", "ok")
        elif genre == "profil":
            n = collecte.importer_profil(db, jeu, envoi.filename, contenu, cfg["PREUVES"])
            flash(f"Profil fictif importé : {n} éléments.", "ok")
        elif genre == "reference":
            _importer_reference(db, jeu, envoi.filename, contenu)
        elif genre == "analyse":
            _importer_analyse(db, jeu, f, envoi.filename if envoi else "", contenu)
        else:
            abort(404)
    except (collecte.ErreurImport, UnicodeDecodeError) as e:
        flash(str(e), "erreur")
    return redirect(url_for("vues.echanges"))


def _texte_envoye(nom, contenu):
    if (nom or "").lower().endswith(".csv"):
        return ia.lire_inventaire_csv(contenu)
    return contenu.decode("utf-8-sig")


def _importer_reference(db, jeu, nom, contenu):
    elements = ia.remplacer_ip_par_alias(db, jeu, ia.lire_affirmations(_texte_envoye(nom, contenu)))
    if any(not e["hote"] or not e["port"] for e in elements):
        raise collecte.ErreurImport("Chaque élément de référence doit avoir un hôte et un port.")
    cles = [(e["hote"], e["port"], e["proto"]) for e in elements]
    if len(set(cles)) != len(cles):
        raise collecte.ErreurImport("La référence contient des doublons.")
    if db.execute("SELECT 1 FROM reference WHERE jeu_id=?", (jeu["id"],)).fetchone():
        raise collecte.ErreurImport("Une référence existe déjà : elle est figée avant l'évaluation.")
    with db:
        db.executemany("INSERT INTO reference (jeu_id,hote,port,proto,service,version,priorite) "
                       "VALUES (?,?,?,?,?,?,?)", [(jeu["id"], *c, e["service"], e["version"], e["priorite"])
                                                for c, e in zip(cles, elements)])
    flash(f"Référence figée : {len(elements)} services.", "ok")


def _importer_analyse(db, jeu, f, nom, contenu):
    approche, analyste = f.get("approche"), f.get("analyste", "").strip()
    brut = _texte_envoye(nom, contenu) if contenu else f.get("brut", "")
    if approche not in ("A", "B") or not analyste or not brut.strip():
        raise collecte.ErreurImport("Approche, analyste et contenu sont obligatoires.")
    modele = f.get("modele", "").strip() or None
    if approche == "B" and not modele:
        raise collecte.ErreurImport("Indiquez le modèle d'IA utilisé.")
    minutes = _nombre(f.get("minutes")) if f.get("minutes", "").strip() else None
    if f.get("minutes", "").strip() and (minutes is None or minutes <= 0):
        raise collecte.ErreurImport("Durée invalide.")
    n = ia.importer_analyse(db, jeu, approche, analyste, modele, f.get("prompt", "").strip() or None,
                            minutes * 60 if minutes else None, brut)
    flash(f"Analyse {approche} importée : {n} affirmations.", "ok")


def _csv(nom, entetes, lignes):
    tampon = io.StringIO()
    ecrivain = csv.writer(tampon, delimiter=";")
    ecrivain.writerow(entetes)
    for ligne in lignes:  # une cellule commençant par = + - @ serait exécutée par un tableur
        ecrivain.writerow(["'" + str(v) if str(v)[:1] in "=+-@" and v != "" else v
                           for v in ("" if x is None else x for x in ligne)])
    return Response("\ufeff" + tampon.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={nom}"})


@bp.get("/export/<genre>")
def exporter(genre):
    jeu = jeu_courant()
    obs = observations(jeu)
    if genre == "donnees":
        return Response(ia.donnees_anonymisees(obs), mimetype="text/plain",
                        headers={"Content-Disposition": f"attachment; filename=donnees_{re.sub('[^a-z0-9]+', '_', jeu['nom'].lower()).strip('_')}.txt"})
    if genre == "inventaire":
        champs = ["uid", "alias", "ip", "nom", "segment", "port", "proto", "service", "produit",
                  "version", "score", "niveau", "justification", "recommandation", "nb_preuves"]
        return _csv("akarte_inventaire.csv", ["origine"] + champs,
                    [[jeu["origine"]] + [o[c] for c in champs] for o in obs])
    if genre == "validation":
        return _csv("akarte_validation.csv",
                    ["origine", "id", "auteur", "nature", "texte", "references", "controle", "statut",
                     "type_erreur", "justification", "correction", "validateur", "horodatage"],
                    [[jeu["origine"], a["uid"], a["origine"], a["nature"], a["texte"],
                      " ".join(a["citees"]), a["controle"], d.get("statut", "en_attente"),
                      d.get("type_erreur"), d.get("justification"),
                      json.dumps(d["correction"], ensure_ascii=False) if d.get("correction") else "",
                      d.get("validateur"), d.get("decide_le")]
                     for an in analyses(jeu, "B") for a in affirmations(an["id"], obs)
                     for d in (reversed(a["historique"]) if a["historique"] else [{}])])
    if genre == "benchmark":
        lignes, nb_ref = resultats(jeu)
        return Response(json.dumps({"origine": jeu["origine"], "reference": nb_ref, "resultats": lignes},
                                   ensure_ascii=False, indent=2), mimetype="application/json",
                        headers={"Content-Disposition": "attachment; filename=akarte_benchmark.json"})
    abort(404)
