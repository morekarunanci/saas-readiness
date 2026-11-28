# Forensic Readiness Analyser

Prototype for the MSc Cloud Computing thesis *A Forensic Readiness Framework for Detecting and Investigating Cloud Account Hijacking in SaaS Environments with Optional AI Enhancement*.

It reads public incident reports and shows which evidence (sign-in, audit and login logs) would still be available on each Microsoft 365 or Google Workspace licence, given the attack duration and the delay before investigation.

## Layers

| Layer | Code | What it does |
| --- | --- | --- |
| 1. Extraction | `readiness/layer1.py` | Finds the platform, five attack techniques and the attack duration in a report |
| Knowledge base | `readiness/knowledge.py` | Logs needed per technique and log retention per licence |
| 2. Retention check | `readiness/layer2.py` | Compares evidence age with retention: `available`, `expired`, `not_on_licence`, `unknown_age` |
| 3. Case file | `readiness/layer3.py` | Evidence register, investigation workflow, SHA-256 case hash |

The optional AI layer (Layer 4) is not implemented; it is assessed qualitatively in the thesis.

## Run the website locally

```
python -m venv venv
venv\Scripts\activate
pip install django
python manage.py runserver
```

Open http://127.0.0.1:8000. Upload one or many `.txt` reports (or paste them, separated by a line containing only `---`), set the delay in days, and click Analyse. Results can be downloaded as CSV or JSON.

## Useful commands

```
python manage.py evaluate_labels
```

## Cloud pipeline

An AWS SAM stack (`readiness-pipeline`, region eu-north-1): a report uploaded to `raw/` in S3 triggers a Lambda function that runs Layers 1 to 3 and writes the case file to `results/` and an item to DynamoDB. Deploy from AWS CloudShell with `sam build` and `sam deploy`.

## Data

The report texts are public documents used for analysis only and are not included in this repository. Retention figures were checked against provider documentation on 1 November 2026 and should be re-verified before reuse.
