"""search-creation-time-filter-malformed-value-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-creation-time-filter-malformed-value-rejected"
GROUP = "search"
SERVICES = ["sagemaker"]

_MARK = "probe-window"


def _budget(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the check's remaining time less ``reserve_s``
    but never under 5 s; ``cap_s`` when the check runs without a budget."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - reserve_s))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The code and message ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the search to be refused, but it returned {result!r}")


def _found(sm, mark: str, op: str, value: str) -> set[str]:
    """Experiments carrying ``mark`` whose CreationTime satisfies ``op value``."""
    expression = {
        "Filters": [
            {"Name": f"Tags.{_MARK}", "Operator": "Equals", "Value": mark},
            {"Name": "CreationTime", "Operator": op, "Value": value},
        ]
    }
    page = sm.search(Resource="Experiment", SearchExpression=expression)
    return {r["Experiment"]["ExperimentName"] for r in page["Results"]}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreationTime filter compares a UTC ISO 8601 date-time against the experiment's creation,
    and a value that is not a date-time is refused while the well-formed filter still answers.
    """
    sm = ctx.client("sagemaker")
    mark = ctx.unique_name("cw")
    name = ctx.unique_name("sim2real-behav-window-")
    sm.create_experiment(ExperimentName=name, Tags=[{"Key": _MARK, "Value": mark}])
    ctx.on_cleanup(_teardown(lambda: sm.delete_experiment(ExperimentName=name), "ResourceNotFound"))

    created = sm.describe_experiment(ExperimentName=name)["CreationTime"]
    hour_before = (created - datetime.timedelta(hours=1)).astimezone(datetime.timezone.utc)
    earlier = hour_before.strftime("%Y-%m-%dT%H:%M:%S.000Z")

    deadline = time.monotonic() + _budget(ctx, 120.0, 60)
    after = _found(sm, mark, "GreaterThan", earlier)
    while after != {name} and time.monotonic() < deadline:
        time.sleep(2)
        after = _found(sm, mark, "GreaterThan", earlier)
    assert after == {name}, f"CreationTime GreaterThan an hour earlier found {sorted(after)!r}"
    before = _found(sm, mark, "LessThan", earlier)
    assert before == set(), f"CreationTime LessThan an hour earlier found {sorted(before)!r}"

    malformed = "last-tuesday"
    code, message = _refusal(lambda: _found(sm, mark, "GreaterThan", malformed))
    assert code == "ValidationException", f"a non-date-time CreationTime value gave {code!r}"
    assert message == "CreationTime cannot be parsed into a Date value.", f"refusal message was {message!r}"

    # Search reads an eventually consistent index: the match is re-read within the same budget.
    deadline = time.monotonic() + _budget(ctx, 120.0, 60)
    again = _found(sm, mark, "GreaterThan", earlier)
    while again != {name} and time.monotonic() < deadline:
        time.sleep(2)
        again = _found(sm, mark, "GreaterThan", earlier)
    assert again == {name}, f"after the refusal the well-formed filter found {sorted(again)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
