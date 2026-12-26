# AKaRTE AI

**From Observations to Evidence**

AI-assisted defensive asset inventory, evidence-based analysis and human validation platform.

![Python](https://img.shields.io/badge/tested_with-Python_3.15.1-0F7A4F)
![Flask](https://img.shields.io/badge/Flask-3.1-0F7A4F)
![Runs offline](https://img.shields.io/badge/runs-offline-0F7A4F)
![License](https://img.shields.io/badge/license-MIT-946B1A)

![Attack surface map built from the synthetic dataset, with 14 services in three segments](docs/map.png)

*All screenshots below use synthetic data or anonymised aggregates.*

## Project overview

A language model can summarise a network scan in about a minute. A fluent sentence is not evidence, though: a wrong version or a missing service can send a team to the wrong machine.

AKaRTE AI reads existing Nmap XML files, builds a prioritised map of exposed services, and links every AI statement to the exact source line, a SHA-256 fingerprint and a human decision.

> **AKaRTE AI never scans, exploits or contacts a target, and it never calls an AI service.** It only reads files that you import.

The interface and the code comments are in French.

## Project objectives

- Turn raw reconnaissance output into a clear, prioritised inventory.
- Keep each AI statement traceable to its evidence.
- Require a justified human decision for each statement.
- Measure what AI brings compared with a conventional analysis.
- Limit the data sent to a cloud model.

## Features

- **Controlled import**: XML parsed with `defusedxml`. A laboratory scan containing an address outside the allowlist is rejected.
- **Normalisation**: duplicates are merged and all their evidence lines are kept.
- **Prioritised map and inventory**: filters by priority, segment and keyword, with keyboard navigation on the map.
- **Evidence page**: the source line is displayed and the file fingerprint is recomputed each time.
- **Anonymised package**: IP addresses, MAC addresses, host names, segment names and commands are left out.
- **Human validation**: confirmed, incorrect, incomplete or not verifiable, always with a justification. Database triggers block edits and deletions of past decisions.
- **Benchmark**: conventional analysis (A), raw AI (B) and validated AI (C) compared with a human reference.
- **Exports**: CSV and JSON.

## Architecture

```mermaid
flowchart LR
  X[Nmap XML files] --> I[Allowlist check and SHA-256]
  I --> N[Normalisation and deduplication]
  N --> B[(SQLite)]
  B --> C[Inventory and prioritised map]
  B --> P[Anonymised package]
  P -. copied by a human .-> L[LLM, outside the application]
  L -. JSON imported by a human .-> A[AI statements]
  A --> K[Automatic evidence check]
  K --> H[Human decision]
  H --> M[Benchmark A, B, C]
```

## Technology stack

| Layer | Choice |
|---|---|
| Server | Python, Flask |
| Storage | SQLite |
| XML parsing | defusedxml |
| Map | Cytoscape.js |
| Charts | Chart.js |
| Tests | pytest, 31 tests |

Front-end libraries and fonts are bundled. No CDN is used.

## Installation

The project was tested with Python 3.15.1 on Windows 11. Other versions and systems have not been tested.

```powershell
git clone https://github.com/Ayoublaa/AKaRTE-AI.git
cd AKaRTE-AI
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m pytest
.\.venv\Scripts\python scripts\charger_demo.py
.\.venv\Scripts\python run.py
```

Open http://127.0.0.1:5000. `charger_demo.py` loads the synthetic dataset, so you can try the application without any scan.

On Linux or macOS, replace `.\.venv\Scripts\python` with `.venv/bin/python` and `scripts\charger_demo.py` with `scripts/charger_demo.py`.

## Configuration

| File | Purpose |
|---|---|
| `config/perimetre.json` | Allowed addresses and exposure level of each segment. The defaults are private addresses of an isolated training laboratory. Replace them with your own authorised scope. |
| `config/regles_priorisation.json` | Impact level and recommendation for each service type |
| `config/prompt_synthese_v2.txt` | Prompt used in the study |
| `config/revisions_reference.json` | Priorities of the human reference before its revision |

Set `AKARTE_INSTANCE` to store the database in another folder. The application listens on `127.0.0.1` only. It has no user accounts and is not designed to be exposed on a network.

## Usage

1. Export an Nmap scan of **systems you are authorised to assess** in XML format (`-oX`).
2. Open **Importer et préparer** and import the file.
3. Explore the **Carte** (map) and **Inventaire** (inventory) pages, then open the evidence of a service.
4. Copy the prompt and the anonymised data into the model you have chosen.
5. Import its JSON answer. In **Validation**, decide on each statement and justify your decision.
6. Read the **Benchmark** page once a human reference has been imported.

## Screenshots

| Overview | Human validation |
|---|---|
| ![Overview page with the synthetic dataset](docs/overview.png) | ![Validation page with the synthetic dataset](docs/validation.png) |

Benchmark of dataset 2 from the study, aggregated values only:

![Durations and priority agreement for the three approaches](docs/benchmark.png)

## Experimental methodology

**Experiment 1** compares three approaches on two datasets of real laboratory services (12 and 14 services):

- **A, conventional analysis**: one student lists and ranks the services. Google was allowed, including its AI-generated summaries.
- **B, raw AI**: ChatGPT 6.2 Sol, Medium setting, memory disabled, with a fixed prompt and anonymised data.
- **C, validated AI**: the other student judges every statement from B.

Roles were swapped between the two datasets. A service is identified by host, port and protocol.

**Experiment 2** asks both students and the model to rank 16 fictional services independently, without a search engine or AI for the students. There is no answer key: only agreement is measured.

Priority = exposure (1 to 3) × impact (1 to 3). A score of 6 or more is high, and 3 or more is medium. This is an internal sorting rule, **not a CVSS score**.

## Results and limitations

| | Dataset 1 (12 services) | Dataset 2 (14 services) |
|---|---|---|
| Duration of A | 7 min 27 s | 9 min 54 s |
| Duration of B | 55 s | 1 min 13 s |
| Total duration of C | 10 min 59 s (+47% vs A) | 12 min 14 s (+24% vs A) |
| Services found by A, B and C | 12/12 | 14/14 |
| Priority agreement of A, before then after reference revision | 7, then 6 | 7, then 8 |
| Priority agreement of B and C, before then after reference revision | 9, then 12 | 10, then 12 |

- 60 AI statements were examined: 43 confirmed and 17 not verifiable with the available data. None was marked incorrect, and no hallucination was observed.
- In experiment 2, all three answers match for 8 services: 8/16 (50%) of the proposed services, or 8/15 (53.3%) of those with three valid answers.

Please read these results with care:

- Two evaluators, one model and small datasets: the results are descriptive and do not show that one approach is better.
- Finding 100% of the services is a ceiling effect, because the data were already structured.
- Five reference priorities were revised after questions from an AI writing assistant, which knew the ChatGPT answers. This is why both agreement values are shown.
- In dataset 2, two AI priorities confirmed by the human reviewer were later contradicted by the reference. This is compatible with automation bias but does not demonstrate it.
- In dataset 2, a short announcement message preceded the prompt.
- Only TCP ports were studied. The repeatability of the model was not measured.

Raw laboratory data and original evidence are not published here.

## Responsible AI

- **Data minimisation**: only aliases, zones, ports, protocols, services and versions are sent. Anonymisation is imperfect, because a rare version can still identify a system.
- **Human control**: the automatic check flags problems but never decides.
- **Disclosure**: the authors defined the requirements, then ran the laboratory collection, the analyses, the validations and the reference. The code, the document drafts and part of the documentation were generated with Claude and Claude Code. ChatGPT produced the summaries studied in the experiments.
- **Next improvement**: record the human priority before showing the one proposed by the AI.

## Authors

- **Ayoub LAAFAR**: conventional analysis of dataset 1, AI analysis and 32 validation decisions on dataset 2
- **Kaoutar MENACERA**: AI analysis and 28 validation decisions on dataset 1, conventional analysis of dataset 2

Joint work: requirements, laboratory setup, data collection, installation and testing, human reference.

## Academic context

EMSI Marrakech, Cybersecurity and Network Infrastructure (5CIR), 2026/2027.
Module: AI-assisted ethical hacking. Supervisor: Pr. Yassine SADQI.

## Ethical disclaimer

This project is intended for education and defence. Use it only with data from systems you own or are explicitly authorised to assess. It contains no exploit, no scanner and no offensive automation. The collection for the study took place in an isolated laboratory of deliberately vulnerable containers, and no vulnerability was exploited.

## License

[MIT](LICENSE). See [third-party components](THIRD_PARTY_NOTICES.md).
