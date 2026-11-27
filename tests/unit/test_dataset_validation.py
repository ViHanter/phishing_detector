import pandas as pd
import pytest
from ml.dataset import URL_FEATURE_NAMES, load_feature_csv


def make_frame(labels=(0, 1)):
    rows = []
    for label in labels:
        row = {name: 0.0 for name in URL_FEATURE_NAMES}
        row["label"] = label
        rows.append(row)
    return pd.DataFrame(rows)


def test_load_feature_csv_accepts_binary_labels(tmp_path):
    path = tmp_path / "features.csv"
    make_frame().to_csv(path, index=False)
    X, y = load_feature_csv(path)
    assert list(X.columns) == URL_FEATURE_NAMES
    assert y.tolist() == [0, 1]


def test_load_feature_csv_rejects_infinite_features(tmp_path):
    path = tmp_path / "features.csv"
    frame = make_frame()
    frame.loc[0, "url_length"] = float("inf")
    frame.to_csv(path, index=False)
    with pytest.raises(ValueError, match="конечные"):
        load_feature_csv(path)


def test_load_feature_csv_requires_both_classes(tmp_path):
    path = tmp_path / "features.csv"
    make_frame((0, 0)).to_csv(path, index=False)
    with pytest.raises(ValueError, match="оба класса"):
        load_feature_csv(path)
