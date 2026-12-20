import pandas as pd

from src.evaluation.errors import build_report, by_scenario, error_frames, rules_per_window


class FakeAlert:
    def __init__(self, identity, rule_id, first, last):
        self.identity, self.rule_id = identity, rule_id
        self.first_seen, self.last_seen = first, last


def _test_frame() -> pd.DataFrame:
    hours = pd.date_range("2026-11-10 09:00", periods=2, freq="1h", tz="UTC")
    return pd.DataFrame(
        {
            "identity": ["alice", "alice", "bob", "bob"],
            "window_start": [hours[0], hours[1], hours[0], hours[1]],
            "scenario": ["normal", "iam_recon", "benign_backup_job", "defense_evasion"],
            "is_attack": [0, 1, 0, 1],
        }
    )


def test_rules_per_window_lists_the_rules_that_fired():
    test = _test_frame()
    alerts = [
        FakeAlert("bob", "S3-001", "2026-11-10T09:10:00Z", "2026-11-10T09:20:00Z"),
        FakeAlert("bob", "AUTH-003", "2026-11-10T09:30:00Z", "2026-11-10T09:31:00Z"),
    ]
    rules = rules_per_window(alerts, test)
    assert rules.tolist() == ["", "", "AUTH-003, S3-001", ""]


def test_error_frames_split_false_positives_and_negatives():
    test = _test_frame()
    pred = pd.Series([0, 0, 1, 0], index=test.index)  # bob/09h : FP ; alice et bob/10h : FN
    frames = error_frames(test, pred, pd.Series([""] * 4, index=test.index))
    assert frames["faux_positifs"]["scenario"].tolist() == ["benign_backup_job"]
    assert sorted(frames["faux_negatifs"]["scenario"]) == ["defense_evasion", "iam_recon"]


def test_by_scenario_counts_and_handles_empty():
    test = _test_frame()
    assert by_scenario(test).loc[0, "fenêtres"] == 1
    assert by_scenario(test.iloc[0:0]).empty


def test_report_names_each_approach_and_the_errors():
    test = _test_frame()
    preds = {"règles": pd.Series([0, 1, 1, 0], index=test.index)}
    report = build_report(test, preds, pd.Series(["", "IAM-006", "S3-001", ""], index=test.index))
    assert "## règles" in report
    assert "1 faux positifs, 1 faux négatifs" in report
    assert "benign_backup_job" in report and "S3-001" in report
