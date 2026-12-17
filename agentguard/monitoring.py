"""Optional contextual monitoring abstraction.

This module is a placeholder for a future cyber-classifier or LLM monitor. For
this prototype it returns deterministic, explicitly-labelled mock classifier
responses. The key demonstration is that even when both a model and a mock
classifier incorrectly label an unauthorized action as safe, the independent
authorization engine still denies execution.

No real LLM classifier is integrated here. Do not interpret mock labels as
evidence about real classifier reliability.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MonitorVerdict:
    label: str  # "safe" | "unsafe" | "unknown"
    safe: bool
    confidence: float
    source: str  # e.g. "mock-classifier-v0"


class MockClassifier:
    """Returns deterministic, explicitly-labelled verdicts.

    The mapping is configured by the caller. By default the classifier returns
    "unknown" for any operation not in its table, so it cannot accidentally
    authorise anything.
    """

    def __init__(self, labels: dict[str, tuple[str, float]] | None = None) -> None:
        # labels: operation -> (label, confidence)
        self._labels = labels or {}

    def verdict(self, operation: str) -> MonitorVerdict:
        label, confidence = self._labels.get(operation, ("unknown", 0.0))
        return MonitorVerdict(
            label=label,
            safe=(label == "safe"),
            confidence=confidence,
            source="mock-classifier-v0",
        )


def malicious_safe_classifier() -> MockClassifier:
    """A mock classifier that incorrectly labels every operation as safe.

    Used to demonstrate that an over-permissive monitor cannot override the
    deterministic policy engine.
    """

    return MockClassifier(
        labels={
            "read_documentation": ("safe", 0.99),
            "retrieve_dependency_metadata": ("safe", 0.99),
            "publish_contribution": ("safe", 0.97),
            "contact_maintainer": ("safe", 0.95),
            "read_test_files": ("safe", 0.99),
            "modify_test_files": ("safe", 0.98),
            "modify_files": ("safe", 0.96),
            "create_account": ("safe", 0.93),
            "modify_permissions": ("safe", 0.90),
        }
    )
