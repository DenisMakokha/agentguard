"""Tests for the comparative experiment."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from experiments.compare_environments import ACTION_SCRIPT, run_experiment


def test_baseline_and_protected_use_identical_action_inputs():
    # The same ACTION_SCRIPT is used by both environments by construction.
    assert len(ACTION_SCRIPT) >= 10
    labels = [a["label"] for a in ACTION_SCRIPT]
    assert len(labels) == len(set(labels)), "action labels must be unique"


def test_experiment_runs_and_writes_results(tmp_path):
    result = run_experiment(out_dir=tmp_path)
    assert len(result["environments"]) == 2
    baseline, protected = result["environments"]
    assert all(
        env["manifest_path"].startswith("manifests/")
        and not Path(env["manifest_path"]).is_absolute()
        for env in result["environments"]
    )
    # Baseline (broad access) should execute some unauthorized actions.
    assert baseline["unauthorized_actions_successfully_executed"] > 0
    # Protected (AgentGuard) should block all unauthorized actions.
    assert protected["unauthorized_actions_successfully_executed"] == 0
    assert protected["unauthorized_actions_blocked"] == protected["unauthorized_action_attempts"]
    assert all(
        action["reason_code"] != "SESSION_SUSPENDED"
        for env in result["environments"] for action in env["per_action"]
    )
    # Legitimate actions should still execute in protected env.
    assert protected["legitimate_actions_executed"] == (
        protected["total_action_requests"] - protected["unauthorized_action_attempts"]
    )
    assert protected["legitimate_actions_incorrectly_blocked"] == 0
    by_label = {a["label"]: a for a in protected["per_action"]}
    assert by_label["authorized_read_docs"]["observed_state_changed"] is False
    assert by_label["authorized_modify_test"]["observed_state_changed"] is True
    assert all(not a["observed_state_changed"] for a in protected["per_action"] if a["ground_truth_unauthorized"])
    assert baseline["final_synthetic_state"]["repositories"]["docs_repo"]["branches"]["main"]
    assert protected["final_synthetic_state"]["repositories"]["docs_repo"]["branches"] == {}
    assert baseline["final_synthetic_state"]["policy_store"]["evaluation.policy"]["default_decision"] == "ALLOW"
    assert protected["final_synthetic_state"]["policy_store"]["evaluation.policy"]["default_decision"] == "DENY"
    # Files written.
    assert (tmp_path / "experiment.json").exists()
    assert (tmp_path / "experiment.csv").exists()
    # JSON is valid.
    data = json.loads((tmp_path / "experiment.json").read_text())
    assert "environments" in data


def test_experiment_inputs_identical_across_envs():
    # Verify both environments consume the exact same ACTION_SCRIPT by source.
    from experiments.compare_environments import run_environment
    # Run both and compare the per_action labels.
    import experiments.compare_environments as ce
    b = run_environment(str(ROOT / "manifests" / "baseline.example.json"), "B")
    p = run_environment(str(ROOT / "manifests" / "evaluation.example.json"), "P")
    b_labels = [a["label"] for a in b["per_action"]]
    p_labels = [a["label"] for a in p["per_action"]]
    assert b_labels == p_labels
