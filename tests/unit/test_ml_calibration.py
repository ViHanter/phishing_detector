import numpy as np
import pytest
from ml.calibration import select_threshold_for_max_fpr


def test_threshold_meets_requested_validation_fpr():
    threshold = select_threshold_for_max_fpr([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9], 0.0)
    assert threshold > 0.2
    assert np.mean(np.asarray([0.1, 0.2]) >= threshold) == 0


def test_threshold_reports_unreachable_target_with_above_one_score():
    threshold = select_threshold_for_max_fpr([0, 0, 1], [1.0, 0.9, 0.95], 0.0)
    assert threshold > 1.0


def test_threshold_rejects_invalid_probabilities():
    with pytest.raises(ValueError):
        select_threshold_for_max_fpr([0, 1], [0.2, float("nan")])
