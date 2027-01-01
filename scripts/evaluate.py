"""Évaluation reproductible : classification, extraction d'IOC et corrélation.

    python scripts/evaluate.py                # évalue le modèle versionné
    python scripts/evaluate.py --retrain      # réentraîne d'abord TF-IDF + régression logistique et compare

Résultats : docs/evaluation/results.json, RESULTS.md et confusion_matrix.png.
Le seuil de corrélation n'est pas réglé ici : il est fixé dans backend/correlation/engine.py.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "p1_ai")]

from backend.analysis import run_analysis  # noqa: E402
from backend.correlation.engine import THRESHOLD, compare, text_similarities  # noqa: E402
from cti_ai.api import CTIAnalyzer  # noqa: E402
from cti_ai.classification.base import load_split  # noqa: E402
from cti_ai.evaluation.classification_eval import load_partition  # noqa: E402
from cti_ai.evaluation.ioc_eval import evaluate_ioc_extraction  # noqa: E402
from cti_ai.evaluation.metrics import classification_metrics, selective_metrics  # noqa: E402
from cti_ai.labels import CATEGORIES  # noqa: E402

DATA = ROOT / "p1_ai" / "data"
OUT = ROOT / "docs" / "evaluation"
SETS = {"test": "Test ATT&CK (197 extraits, groupes jamais vus)", "cisa_test": "Test externe CISA (40 avis réels)"}


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text("utf-8").splitlines() if line.strip()]


def evaluate_classification(model, thresholds: dict) -> dict:
    out = {}
    for name in SETS:
        texts, y, _, _ = load_partition(name)
        proba = model.predict_proba(texts)
        out[name] = classification_metrics(y, proba)
        prefix = "long_" if name == "cisa_test" else ""
        out[name]["with_abstention"] = selective_metrics(
            y, proba, thresholds[f"{prefix}min_confidence"], thresholds[f"{prefix}min_margin"])
    return out


def retrain() -> dict:
    from cti_ai.classification.adapters import LongDocumentAdapter
    from cti_ai.classification.ml_models import train_sklearn_model

    texts, y, groups, _ = load_split(DATA / "splits" / "train.jsonl")
    model, info = train_sklearn_model("logreg", texts, y, groups, n_jobs=2)
    adapted = LongDocumentAdapter(model)
    scores = {}
    for name in ("val", *SETS):
        split_texts, split_y, _, _ = load_partition(name)
        metrics = classification_metrics(split_y, adapted.predict_proba(split_texts))
        scores[name] = {k: metrics[k] for k in ("accuracy", "macro_f1")}
    return {"best_cv_macro_f1": info["best_cv_macro_f1"], "scores": scores}


def evaluate_iocs() -> dict:
    cisa = [d for d in read_jsonl(DATA / "splits/external_test_cisa.jsonl") if d["extracted_iocs"]]
    held_out = [d for d in cisa if d["report_id"][:9] not in ("cisa-aa20", "cisa-aa21", "cisa-aa22")]
    synthetic = read_jsonl(DATA / "splits/ioc_synthetic.jsonl")
    out = {}
    for name, docs in (("synthetic", synthetic), ("cisa_test", held_out)):
        result = evaluate_ioc_extraction(docs, filter_suspected_fp=True, restrict_gold_to_text=name == "cisa_test")
        result.pop("errors_sample")
        out[name] = result
    return out


def evaluate_correlation(analyzer) -> dict:
    documents = {r["report_id"]: r for r in read_jsonl(ROOT / "data/annotated/reports.jsonl")}
    with (ROOT / "data/annotated/relations.csv").open(encoding="utf-8", newline="") as handle:
        relations = list(csv.DictReader(handle))
    used = sorted({r[k] for r in relations for k in ("report_id_1", "report_id_2")})
    reports = {}
    for rid in used:
        doc = documents[rid]
        # Le texte seul : le titre nomme la menace et rendrait la tâche artificiellement facile.
        analysis = run_analysis(analyzer, "Report", doc["text"], rid, None)
        reports[rid] = {**doc, "owner": "-", "analysis": analysis}
    background = [d["text"] for d in documents.values()]
    rows = []
    for relation in relations:
        a, b = reports[relation["report_id_1"]], reports[relation["report_id_2"]]
        row = compare(a, b, text_similarities(a["text"], [b["text"]], background)[0])
        rows.append({"type": relation["relation_type"], "gold": relation["relation_label"] == "1",
                     "predicted": row["linked"], "score": row["score"]})

    tp = sum(r["gold"] and r["predicted"] for r in rows)
    fp = sum(not r["gold"] and r["predicted"] for r in rows)
    fn = sum(r["gold"] and not r["predicted"] for r in rows)
    precision, recall = tp / max(1, tp + fp), tp / max(1, tp + fn)
    by_type = {kind: {"pairs": len(group), "linked": sum(r["predicted"] for r in group)}
               for kind in sorted({r["type"] for r in rows})
               for group in [[r for r in rows if r["type"] == kind]]}
    return {"threshold": THRESHOLD, "pairs": len(rows), "tp": tp, "fp": fp, "fn": fn, "precision": precision,
            "recall": recall, "f1": 2 * precision * recall / max(1e-9, precision + recall), "by_type": by_type}


def plot_confusion(classification: dict) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    labels = ["Phishing", "Ransomware", "Malware", "Exploitation"]
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.8), layout="constrained")
    for ax, (name, title) in zip(axes, SETS.items()):
        matrix = classification[name]["confusion_matrix"]
        ax.imshow(matrix, cmap="Blues")
        top = max(map(max, matrix))
        for i, row in enumerate(matrix):
            for j, value in enumerate(row):
                ax.text(j, i, value, ha="center", va="center", color="white" if value > top / 2 else "#1f2933")
        ax.set_xticks(range(4), labels, rotation=20)
        ax.set_yticks(range(4), labels)
        ax.set(title=title, xlabel="Classe prédite", ylabel="Classe réelle")
        ax.spines[:].set_visible(False)
    fig.savefig(OUT / "confusion_matrix.png", dpi=130)
    plt.close(fig)


def markdown(result: dict) -> str:
    fmt = "{:.3f}".format
    lines = ["# Résultats d'évaluation", "", "Fichier généré par `python scripts/evaluate.py`. Ne pas modifier à la main.",
             "", "## Classification (TF-IDF + régression logistique)", ""]
    for name, title in SETS.items():
        r = result["classification"][name]
        lines += [f"### {title}", "", f"Accuracy {fmt(r['accuracy'])} · Precision macro {fmt(r['macro_precision'])} · "
                  f"Recall macro {fmt(r['macro_recall'])} · **F1 macro {fmt(r['macro_f1'])}**", "",
                  "| Catégorie | Precision | Recall | F1 | Documents |", "|---|---|---|---|---|"]
        lines += [f"| {c} | {fmt(v['precision'])} | {fmt(v['recall'])} | {fmt(v['f1'])} | {v['support']} |"
                  for c, v in r["per_class"].items()]
        a = r["with_abstention"]
        lines += ["", f"Avec abstention (`uncertain`) : {a['coverage']:.0%} des documents reçoivent une catégorie, "
                  f"avec une accuracy de {fmt(a['selective_accuracy'])}.", "",
                  "Matrice de confusion (lignes : classe réelle, colonnes : classe prédite) :", "",
                  "| | " + " | ".join(CATEGORIES) + " |", "|---" * 5 + "|"]
        lines += [f"| **{c}** | " + " | ".join(map(str, row)) + " |" for c, row in zip(CATEGORIES, r["confusion_matrix"])]
        lines.append("")
    lines += ["![Matrices de confusion](confusion_matrix.png)", "", "## Extraction des IOC", "",
              "| Jeu | Documents | Precision | Recall | F1 |", "|---|---|---|---|---|"]
    names = {"synthetic": "Cas limites synthétiques", "cisa_test": "Avis CISA (IOC publiés par les auteurs)"}
    for name, r in result["iocs"].items():
        m = r["micro"]
        lines.append(f"| {names[name]} | {r['n_docs']} | {fmt(m['precision'])} | {fmt(m['recall'])} | {fmt(m['f1'])} |")
    lines += ["", "Détail par type sur les avis CISA :", "", "| Type | Precision | Recall | F1 |", "|---|---|---|---|"]
    lines += [f"| {t} | {fmt(v['precision'])} | {fmt(v['recall'])} | {fmt(v['f1'])} |"
              for t, v in result["iocs"]["cisa_test"]["per_type"].items()]
    c = result["correlation"]
    lines += ["", "## Corrélation entre rapports", "",
              f"{c['pairs']} paires de `data/annotated/relations.csv`, seuil {c['threshold']}. "
              f"Precision {fmt(c['precision'])} · Recall {fmt(c['recall'])} · F1 {fmt(c['f1'])}.", "",
              "| Relation annotée | Paires | Signalées comme liées |", "|---|---|---|"]
    lines += [f"| {kind} | {v['pairs']} | {v['linked']} |" for kind, v in c["by_type"].items()]
    if "retrain" in result:
        r = result["retrain"]
        lines += ["", "## Réentraînement", "", f"F1 macro en validation croisée : {fmt(r['best_cv_macro_f1'])}.", "",
                  "| Jeu | Accuracy | F1 macro |", "|---|---|---|"]
        lines += [f"| {k} | {fmt(v['accuracy'])} | {fmt(v['macro_f1'])} |" for k, v in r["scores"].items()]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--retrain", action="store_true", help="réentraîne le modèle sans remplacer celui versionné")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    analyzer = CTIAnalyzer()
    classifier = analyzer._load_classifier()
    thresholds = json.loads((ROOT / "p1_ai/models/selected_classifier.json").read_text("utf-8"))["thresholds"]
    result = {"classification": evaluate_classification(classifier, thresholds), "iocs": evaluate_iocs(),
              "correlation": evaluate_correlation(analyzer)}
    if args.retrain:
        result["retrain"] = retrain()
    (OUT / "results.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), "utf-8", newline="\n")
    report = markdown(result)
    (OUT / "RESULTS.md").write_text(report, "utf-8", newline="\n")
    plot_confusion(result["classification"])
    sys.stdout.reconfigure(encoding="utf-8")
    print(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
