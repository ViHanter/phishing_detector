"""Validate a CSV already downloaded by the project owner; no network access."""
import argparse
from pathlib import Path
from ml.dataset import load_feature_csv


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("csv", help="CSV containing runtime features and label")
    parser.add_argument("--label", default="label")
    args = parser.parse_args()
    X, y = load_feature_csv(args.csv, args.label)
    print(f"Validated {len(X)} rows; features={len(X.columns)}; class_counts={y.value_counts().to_dict()}")


if __name__ == "__main__":
    main()
