"""AgentGuard: task-specific authorization for autonomous AI agents.

A research proof of concept investigating whether a machine-enforced,
default-deny, task-specific authorization manifest combined with an
independent execution gateway can prevent unauthorized agent operations
while preserving legitimate evaluation capabilities.

Core principle: **Access is not authorization.**

This package is a research prototype. It is not a production security product.
"""

__version__ = "0.1.1"

__all__ = [
    "manifest",
    "policy",
    "executor",
    "audit",
    "monitoring",
    "containment",
    "gateway",
    "cli",
]
