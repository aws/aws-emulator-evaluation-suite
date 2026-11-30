"""How long a fidelity test may run on an emulator, and the one retry rule for a timeout.

A test gets ``EMULATOR_MAX_BUDGET_S`` when it waits out an AWS-defined period (``timing:real-time``)
or requires a slow tool (``SLOW_TOOLS``) in its own ``require_tools(...)`` calls, else
``EMULATOR_BUDGET_S``. No manifest carries a budget.
"""

import argparse
import math
from collections.abc import Iterable

#: A test's budget on an emulator.
EMULATOR_BUDGET_S = 60.0
#: The budget of a real-time test or one that drives a slow tool; no test's budget exceeds it.
EMULATOR_MAX_BUDGET_S = 600.0
#: The binaries that make a test slow: IaC deploys and image builds.
SLOW_TOOLS = frozenset({"cdk", "terraform", "tofu", "docker"})
#: The budget of the one retry a timed-out test gets when a run retries timeouts.
RETRY_BUDGET_S = 180.0
#: A test whose graded step waits out an AWS-defined period (a TTL, a schedule, a metric period).
REAL_TIME_TAG = "timing:real-time"


def is_positive_seconds(value: object) -> bool:
    """Whether ``value`` is a finite, positive int or float of seconds; a bool never is."""
    return (
        isinstance(value, int | float)
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value > 0
    )


def require_positive_seconds(value: object, what: str) -> float:
    """``value`` as a float when it is positive seconds, else ``ValueError`` naming ``what``."""
    if not is_positive_seconds(value):
        raise ValueError(f"{what} must be a positive number of seconds, not {value!r}")
    return float(value)


def check_budget(
    tags: Iterable[str], *, explicit: float | None = None, tools: Iterable[str] = ()
) -> float:
    """The test's budget, in seconds: the caller's ``explicit`` one, else the rule's."""
    if explicit is not None:
        return require_positive_seconds(explicit, "timeout_s")
    if REAL_TIME_TAG in frozenset(tags) or SLOW_TOOLS & frozenset(tools):
        return EMULATOR_MAX_BUDGET_S
    return EMULATOR_BUDGET_S


def positive_seconds(value: str) -> float:
    """Argparse type: a finite, positive number of seconds."""
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value!r} is not a number of seconds") from None
    if not is_positive_seconds(seconds):
        raise argparse.ArgumentTypeError(f"{value!r} must be a positive number of seconds")
    return seconds
