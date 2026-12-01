"""Helper package for the standalone offline ble-bridge E2E test suite."""

from __future__ import annotations

from typing import Callable, TypeVar

F = TypeVar("F", bound=Callable)


def tier(level: int) -> Callable[[F], F]:
    """Tag a TestCase class or test method with its tier number (1..4)."""
    def decorator(obj: F) -> F:
        setattr(obj, "_e2e_tier", level)
        return obj
    return decorator


def feature(feature_id: str, label: str = "") -> Callable[[F], F]:
    """Tag a TestCase class or test method with feature ID ('F01'..'F11' or 'MULTI')."""
    def decorator(obj: F) -> F:
        setattr(obj, "_e2e_feature", feature_id)
        if label:
            setattr(obj, "_e2e_feature_label", label)
        return obj
    return decorator


def case_id(tid: str) -> Callable[[F], F]:
    """Tag a test method with its canonical matrix ID (e.g., 'T1-F01-01')."""
    def decorator(obj: F) -> F:
        setattr(obj, "_e2e_case_id", tid)
        return obj
    return decorator