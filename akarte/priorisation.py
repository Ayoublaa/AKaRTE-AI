"""Hiérarchisation transparente : priorité = exposition (1-3) x impact potentiel (1-3).

Ce score est une règle de tri interne. Ce n'est PAS un score CVSS.
"""


def prioriser(obs, regles):
    service = (obs["service"] or "").lower()
    regle = next((r for r in regles["regles"] if service in r["services"]), regles["defaut"])
    score = obs["exposition"] * regle["impact"]
    niveau = "elevee" if score >= 6 else "moyenne" if score >= 3 else "faible"
    return {
        "score": score, "niveau": niveau, "impact": regle["impact"], "motif": regle["motif"],
        "recommandation": regle["recommandation"],
        "justification": f"Exposition {obs['exposition']}/3 (segment {obs['segment']}) × "
                         f"impact {regle['impact']}/3 : {regle['motif']}",
    }
