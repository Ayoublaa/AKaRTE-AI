"""Mesures du benchmark. Une mesure impossible vaut None, jamais une valeur inventée.

Unité comparée : un service exposé, identifié par (hôte, port, protocole).
Seules les affirmations de nature « observation » portant un port sont comparées
à la référence humaine.
"""
from .ia import services_compatibles, versions_compatibles


def _cle(e):
    return (e["hote"], e["port"], e["proto"])


def _juste(e, ref):
    return services_compatibles(e["service"], ref["service"]) and versions_compatibles(e["version"], ref["version"])


def evaluer(elements, reference):
    ref = {_cle(r): r for r in reference}
    if not ref:
        return None
    vus, justes, faux, doublons = set(), set(), 0, 0
    classes = accords = 0
    for e in elements:
        cle = _cle(e)
        if cle in vus:
            doublons += 1
            continue
        vus.add(cle)
        if cle in ref and _juste(e, ref[cle]):
            justes.add(cle)
            if e["priorite"] and ref[cle]["priorite"]:
                classes += 1
                accords += e["priorite"] == ref[cle]["priorite"]
        else:
            faux += 1
    vp, omissions = len(justes), len(ref) - len(justes)
    precision = vp / (vp + faux) if vp + faux else None
    rappel = vp / len(ref)
    f1 = 2 * precision * rappel / (precision + rappel) if precision and rappel else (
        None if precision is None else 0.0)
    return {"exactes": vp, "incorrectes": faux, "omissions": omissions, "doublons": doublons,
            "precision": precision, "rappel": rappel, "f1": f1,
            "priorites_comparees": classes, "accord_priorite": accords / classes if classes else None}


def elements_bruts(affirmations):
    return [a for a in affirmations
            if a["origine"] == "analyse" and a["nature"] == "observation" and a["port"]]


def elements_valides(affirmations):
    """Approche C : ce qui reste après les décisions humaines."""
    sortie = []
    for a in affirmations:
        if a["nature"] != "observation" or not a["port"]:
            continue
        corr = a["correction"]
        if a["statut"] == "confirme" or a["statut"] == "incomplet" or (
                a["statut"] == "incorrect" and corr):
            sortie.append({c: corr.get(c, a[c]) for c in ("hote", "port", "proto", "service", "version", "priorite")})
    return sortie


def gain(reference_s, mesure_s):
    return (reference_s - mesure_s) / reference_s if reference_s and mesure_s is not None else None
