"""Step 2.6 tests: the confusion matrix maths, and that the headline claims hold."""
import pytest

from pipeline.evaluate import TEST_SEEDS, TRAIN_SEEDS, VALIDATION_SEEDS, confusion, run_all


@pytest.fixture(scope="module")
def results(tmp_path_factory):
    return run_all(tmp_path_factory.mktemp("eval"))


def test_confusion_matrix_maths():
    r = confusion(actual=[1, 1, 1, 0, 0, 0], predicted=[1, 1, 0, 1, 0, 0])
    assert (r["tp"], r["fn"], r["fp"], r["tn"]) == (2, 1, 1, 2)
    assert r["precision"] == r["recall"] == r["f1"] == r["accuracy"] == 0.667


def test_train_validation_and_test_days_never_overlap():
    seeds = TRAIN_SEEDS + VALIDATION_SEEDS + TEST_SEEDS
    assert len(seeds) == len(set(seeds))


def test_hybrid_notices_every_attack_stage(results):
    test = results["test"]
    assert test["hybrid"]["stages_noticed"] == test["hybrid"]["stages_total"] > 0
    assert test["hybrid"]["recall"] >= max(test["rules"]["recall"], test["ml"]["recall"])


def test_normal_noise_rarely_triggers_automatic_action(results):
    quiet = results["noisy_normal"]
    assert quiet["rules"]["fp"] == 0
    assert quiet["confident"]["false_positive_rate"] < 0.005


def test_changed_attacks_fail_safely(results):
    """Fewer high-confidence hits on changed attacks = less automatic action, not wrong action."""
    drift, test = results["drift"], results["test"]
    assert drift["confident"]["recall"] < test["confident"]["recall"]
    assert drift["confident"]["precision"] > 0.95
    assert drift["hybrid"]["recall"] > drift["rules"]["recall"]
