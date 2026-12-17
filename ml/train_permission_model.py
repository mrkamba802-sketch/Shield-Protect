#!/usr/bin/env python3
"""Train Shield Protect's offline manifest-permission classifier.

Dataset: TUANDROMD, UCI ML Repository (CC BY 4.0).
Download TUANDROMD.csv from:
https://archive.ics.uci.edu/dataset/855/tuandromd%2B

Run:
  python -m pip install numpy
  python ml/train_permission_model.py --csv TUANDROMD.csv

The training data is not bundled with Shield Protect. The generated JSON is a
small linear logistic-regression model that runs locally in the Android app.
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

import numpy as np

DATASET_URL = "https://archive.ics.uci.edu/dataset/855/tuandromd%2B"
CITATION = (
    "Borah, P. & Bhattacharyya, D. (2020). TUANDROMD "
    "(Tezpur University Android Malware Dataset). UCI Machine Learning "
    "Repository. DOI: 10.24432/C5560H."
)
THRESHOLD = 0.80
EPOCHS = 450
LEARNING_RATE = 0.035
L2 = 0.005


def load_dataset(csv_path: Path) -> tuple[list[str], np.ndarray, np.ndarray]:
    with csv_path.open("r", encoding="utf-8-sig", newline="") as stream:
        reader = csv.reader(stream)
        header = next(reader)
        label_index = header.index("Label")
        # UCI documents the first 214 feature columns as permission-based.
        # activityCalled is not a permission from the APK manifest, so omit it.
        feature_names = [
            name for name in header[:214] if name != "activityCalled"
        ]
        feature_indices = [header.index(name) for name in feature_names]

        rows: list[list[float]] = []
        labels: list[int] = []
        for row in reader:
            if not row or len(row) != len(header):
                continue
            if row[label_index] not in {"0", "1"}:
                continue
            rows.append([float(row[index]) for index in feature_indices])
            labels.append(int(row[label_index]))

    if len(feature_names) != 213 or len(rows) < 100:
        raise ValueError(
            f"Unexpected TUANDROMD schema: {len(feature_names)} features, "
            f"{len(rows)} rows"
        )
    return (
        feature_names,
        np.asarray(rows, dtype=np.float64),
        np.asarray(labels, dtype=np.float64),
    )


def lcg_random(seed: int):
    state = seed & 0xFFFFFFFF

    def next_value() -> float:
        nonlocal state
        state = (1664525 * state + 1013904223) & 0xFFFFFFFF
        return state / 4294967296.0

    return next_value


def stratified_split(labels: np.ndarray, seed: int = 42):
    random_value = lcg_random(seed)
    train_indices: list[int] = []
    test_indices: list[int] = []

    for class_value in (0, 1):
        indices = np.flatnonzero(labels == class_value).tolist()
        for index in range(len(indices) - 1, 0, -1):
            swap_index = int(random_value() * (index + 1))
            indices[index], indices[swap_index] = (
                indices[swap_index],
                indices[index],
            )
        test_count = round(len(indices) * 0.20)
        test_indices.extend(indices[:test_count])
        train_indices.extend(indices[test_count:])

    for index in range(len(train_indices) - 1, 0, -1):
        swap_index = int(random_value() * (index + 1))
        train_indices[index], train_indices[swap_index] = (
            train_indices[swap_index],
            train_indices[index],
        )

    return np.asarray(train_indices), np.asarray(test_indices)


def fit_logistic_regression(
    features: np.ndarray,
    labels: np.ndarray,
) -> tuple[np.ndarray, float]:
    sample_count, feature_count = features.shape
    weights = np.zeros(feature_count, dtype=np.float64)
    first_moment = np.zeros(feature_count, dtype=np.float64)
    second_moment = np.zeros(feature_count, dtype=np.float64)
    intercept = 0.0
    intercept_m = 0.0
    intercept_v = 0.0

    positive_count = float(labels.sum())
    negative_count = sample_count - positive_count
    class_weights = np.where(
        labels > 0.5,
        sample_count / (2.0 * positive_count),
        sample_count / (2.0 * negative_count),
    )

    beta1, beta2, epsilon = 0.9, 0.999, 1e-8
    for epoch in range(1, EPOCHS + 1):
        logits = np.clip(features @ weights + intercept, -30.0, 30.0)
        probabilities = 1.0 / (1.0 + np.exp(-logits))
        errors = (probabilities - labels) * class_weights

        gradient = (features.T @ errors) / sample_count + L2 * weights
        intercept_gradient = float(errors.mean())

        intercept_m = beta1 * intercept_m + (1.0 - beta1) * intercept_gradient
        intercept_v = beta2 * intercept_v + (1.0 - beta2) * intercept_gradient**2
        corrected_intercept_m = intercept_m / (1.0 - beta1**epoch)
        corrected_intercept_v = intercept_v / (1.0 - beta2**epoch)
        intercept -= (
            LEARNING_RATE
            * corrected_intercept_m
            / (np.sqrt(corrected_intercept_v) + epsilon)
        )

        first_moment = beta1 * first_moment + (1.0 - beta1) * gradient
        second_moment = beta2 * second_moment + (1.0 - beta2) * gradient**2
        corrected_m = first_moment / (1.0 - beta1**epoch)
        corrected_v = second_moment / (1.0 - beta2**epoch)
        weights -= LEARNING_RATE * corrected_m / (np.sqrt(corrected_v) + epsilon)

    return weights, float(intercept)


def evaluate(
    features: np.ndarray,
    labels: np.ndarray,
    weights: np.ndarray,
    intercept: float,
    threshold: float,
) -> dict[str, float | int]:
    logits = np.clip(features @ weights + intercept, -30.0, 30.0)
    probabilities = 1.0 / (1.0 + np.exp(-logits))
    predictions = probabilities >= threshold

    true_positive = int(np.sum(predictions & (labels == 1)))
    false_positive = int(np.sum(predictions & (labels == 0)))
    true_negative = int(np.sum((~predictions) & (labels == 0)))
    false_negative = int(np.sum((~predictions) & (labels == 1)))

    precision = true_positive / max(1, true_positive + false_positive)
    recall = true_positive / max(1, true_positive + false_negative)
    f1 = 2.0 * precision * recall / max(1e-12, precision + recall)
    accuracy = (true_positive + true_negative) / len(labels)

    return {
        "threshold": threshold,
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "tp": true_positive,
        "fp": false_positive,
        "tn": true_negative,
        "fn": false_negative,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", type=Path, required=True)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("app/src/main/assets/permission_ml_model.json"),
    )
    args = parser.parse_args()

    feature_names, features, labels = load_dataset(args.csv)
    train_indices, test_indices = stratified_split(labels)
    validation_weights, validation_intercept = fit_logistic_regression(
        features[train_indices],
        labels[train_indices],
    )
    validation_metrics = [
        evaluate(
            features[test_indices],
            labels[test_indices],
            validation_weights,
            validation_intercept,
            threshold,
        )
        for threshold in (0.45, 0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90)
    ]

    final_weights, final_intercept = fit_logistic_regression(features, labels)
    result = {
        "model": "logistic_regression_binary",
        "schema": "tuandromd_permission_features_v1",
        "featureCount": len(feature_names),
        "label": "malware",
        "threshold": THRESHOLD,
        "intercept": round(final_intercept, 8),
        "coefficients": [round(float(value), 8) for value in final_weights],
        "featureNames": feature_names,
        "training": {
            "dataset": "TUANDROMD (Tezpur University Android Malware Dataset)",
            "datasetUrl": DATASET_URL,
            "citation": CITATION,
            "license": "CC BY 4.0",
            "samples": int(len(labels)),
            "malware": int(labels.sum()),
            "goodware": int(len(labels) - labels.sum()),
            "featureSelection": (
                "First 214 permission-based columns; activityCalled excluded "
                "because it is not an Android manifest permission; 27 API-call "
                "columns excluded."
            ),
            "split": "Stratified 80/20 holdout, deterministic seed 42",
            "optimizer": (
                "Adam logistic regression with inverse-frequency class weights "
                "and L2 regularization"
            ),
            "epochs": EPOCHS,
            "regularization": L2,
            "deploymentThresholdRationale": (
                "Conservative threshold selected to reduce false alerts on-device."
            ),
            "validation": validation_metrics,
        },
        "limitations": [
            "Permission-only static classification; does not inspect API calls or runtime behavior.",
            "Training data dates from 2020 and may not represent modern apps.",
            "Model score is not a calibrated real-world malware probability.",
        ],
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(result, ensure_ascii=False, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    print(
        f"Saved {len(feature_names)}-feature model trained on {len(labels)} "
        f"samples to {args.output}"
    )
    print("Validation at deployment threshold:")
    print(next(item for item in validation_metrics if item["threshold"] == THRESHOLD))


if __name__ == "__main__":
    main()
