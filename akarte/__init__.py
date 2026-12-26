"""AKaRTE AI : From Observations to Evidence."""
import json
import os
import secrets
from pathlib import Path

from flask import Flask, abort, request, session

from . import db

RACINE = Path(__file__).resolve().parent.parent


def _cle_secrete(dossier):
    fichier = dossier / "cle_session"
    if not fichier.exists():
        fichier.write_text(secrets.token_hex(32), encoding="utf-8")
    return fichier.read_text(encoding="utf-8")


def create_app(instance=None, perimetre=None):
    dossier = Path(instance or os.environ.get("AKARTE_INSTANCE", RACINE / "instance"))
    dossier.mkdir(parents=True, exist_ok=True)
    app = Flask(__name__)

    def lire(nom):
        return json.loads((RACINE / "config" / nom).read_text(encoding="utf-8"))

    app.config.update(
        SECRET_KEY=_cle_secrete(dossier), BASE=str(dossier / "akarte.db"),
        PREUVES=str(dossier / "preuves"), MAX_CONTENT_LENGTH=10 * 1024 * 1024,
        TRUSTED_HOSTS=["127.0.0.1", "localhost"], SESSION_COOKIE_SAMESITE="Strict",
        PERIMETRE=perimetre or lire("perimetre.json"), REGLES=lire("regles_priorisation.json"),
        REVISIONS=lire("revisions_reference.json"),
        PROMPT=(RACINE / "config" / "prompt_synthese_v2.txt").read_text(encoding="utf-8"),
        VALIDATEURS=["Ayoub LAAFAR", "Kaoutar MENACERA"])
    app.teardown_appcontext(db.fermer)

    @app.before_request
    def proteger_formulaires():
        session.setdefault("jeton", secrets.token_hex(16))
        if request.method == "POST" and not secrets.compare_digest(
                request.form.get("jeton", ""), session["jeton"]):
            abort(400, "Jeton de formulaire invalide. Rechargez la page.")

    @app.after_request
    def entetes(reponse):
        reponse.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "frame-ancestors 'none'; form-action 'self'")
        reponse.headers["X-Content-Type-Options"] = "nosniff"
        return reponse

    from .vues import bp
    app.register_blueprint(bp)
    with app.app_context():
        db.initialiser()
    return app
