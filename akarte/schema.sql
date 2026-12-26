-- Un "jeu" isole des données : le synthétique et le laboratoire ne se mélangent jamais.
CREATE TABLE IF NOT EXISTS jeux (
  id INTEGER PRIMARY KEY, nom TEXT NOT NULL UNIQUE,
  origine TEXT NOT NULL CHECK (origine IN ('synthetique','laboratoire')));

CREATE TABLE IF NOT EXISTS sources (
  id INTEGER PRIMARY KEY, jeu_id INTEGER NOT NULL REFERENCES jeux(id),
  type TEXT NOT NULL CHECK (type IN ('nmap','profil')),
  nom TEXT NOT NULL, sha256 TEXT NOT NULL, collecte_le TEXT, commande TEXT,
  importe_le TEXT NOT NULL, UNIQUE (jeu_id, sha256));

CREATE TABLE IF NOT EXISTS actifs (
  id INTEGER PRIMARY KEY, jeu_id INTEGER NOT NULL REFERENCES jeux(id),
  alias TEXT NOT NULL, ip TEXT NOT NULL, nom TEXT, segment TEXT NOT NULL,
  exposition INTEGER NOT NULL, UNIQUE (jeu_id, ip), UNIQUE (jeu_id, alias));

CREATE TABLE IF NOT EXISTS observations (
  id INTEGER PRIMARY KEY, actif_id INTEGER NOT NULL REFERENCES actifs(id),
  port INTEGER NOT NULL, proto TEXT NOT NULL, service TEXT, produit TEXT, version TEXT,
  conflit INTEGER NOT NULL DEFAULT 0, UNIQUE (actif_id, port, proto));

-- Une observation dédupliquée garde TOUTES ses preuves (fichier + ligne).
CREATE TABLE IF NOT EXISTS preuves (
  id INTEGER PRIMARY KEY, observation_id INTEGER NOT NULL REFERENCES observations(id),
  source_id INTEGER NOT NULL REFERENCES sources(id), ligne INTEGER NOT NULL,
  service TEXT, produit TEXT, version TEXT);

CREATE TABLE IF NOT EXISTS elements_profil (
  id INTEGER PRIMARY KEY, source_id INTEGER NOT NULL REFERENCES sources(id),
  type TEXT NOT NULL, valeur TEXT NOT NULL, provenance TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS analyses (
  id INTEGER PRIMARY KEY, jeu_id INTEGER NOT NULL REFERENCES jeux(id),
  approche TEXT NOT NULL CHECK (approche IN ('A','B')),
  analyste TEXT NOT NULL, modele TEXT, prompt TEXT, duree_s REAL, duree_validation_s REAL,
  brut TEXT NOT NULL, sha256 TEXT NOT NULL, importe_le TEXT NOT NULL,
  UNIQUE (jeu_id, approche, sha256));

CREATE TABLE IF NOT EXISTS affirmations (
  id INTEGER PRIMARY KEY, analyse_id INTEGER NOT NULL REFERENCES analyses(id),
  origine TEXT NOT NULL DEFAULT 'analyse' CHECK (origine IN ('analyse','ajout_humain')),
  texte TEXT NOT NULL,
  nature TEXT NOT NULL CHECK (nature IN ('observation','interpretation','hypothese')),
  hote TEXT, port INTEGER, proto TEXT, service TEXT, version TEXT, priorite TEXT,
  references_citees TEXT NOT NULL DEFAULT '[]');

-- Historique des décisions humaines : on ajoute, on ne modifie jamais.
CREATE TABLE IF NOT EXISTS decisions (
  id INTEGER PRIMARY KEY, affirmation_id INTEGER NOT NULL REFERENCES affirmations(id),
  statut TEXT NOT NULL CHECK (statut IN ('confirme','incorrect','incomplet','non_verifiable','en_attente')),
  type_erreur TEXT, justification TEXT NOT NULL, correction TEXT NOT NULL DEFAULT '{}',
  validateur TEXT NOT NULL, decide_le TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS decisions_pas_de_modification BEFORE UPDATE ON decisions
  BEGIN SELECT RAISE(ABORT, 'Une décision ne se modifie pas : ajoutez-en une nouvelle.'); END;
CREATE TRIGGER IF NOT EXISTS decisions_pas_de_suppression BEFORE DELETE ON decisions
  BEGIN SELECT RAISE(ABORT, 'Une décision ne se supprime pas.'); END;

CREATE TABLE IF NOT EXISTS reference (
  id INTEGER PRIMARY KEY, jeu_id INTEGER NOT NULL REFERENCES jeux(id),
  hote TEXT NOT NULL, port INTEGER NOT NULL, proto TEXT NOT NULL,
  service TEXT, version TEXT, priorite TEXT, UNIQUE (jeu_id, hote, port, proto));
