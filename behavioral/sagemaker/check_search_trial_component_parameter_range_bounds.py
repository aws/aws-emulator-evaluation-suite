"""search-trial-component-parameter-range-bounds."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-trial-component-parameter-range-bounds"
GROUP = "search"
SERVICES = ["sagemaker"]

_LABEL = "probe-batch"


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


def _matching(sm, batch: str, extra: list[dict]) -> set[str]:
    """Names of trial components tagged with ``batch`` that also satisfy ``extra``."""
    filters = [{"Name": f"Tags.{_LABEL}", "Operator": "Equals", "Value": batch}, *extra]
    names: set[str] = set()
    kwargs = {"Resource": "ExperimentTrialComponent", "SearchExpression": {"Filters": filters}}
    while True:
        page = sm.search(**kwargs)
        names |= {r["TrialComponent"]["TrialComponentName"] for r in page["Results"]}
        if not page.get("NextToken"):
            return names
        kwargs["NextToken"] = page["NextToken"]


def _settled(fetch, expected: set[str], budget_s: float) -> set[str]:
    """``fetch()`` re-read every 2 s until it equals ``expected`` or ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    got = fetch()
    while got != expected and time.monotonic() < deadline:
        time.sleep(2)
        got = fetch()
    return got


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Search compares a numeric trial-component parameter by value: GreaterThan and LessThan
    exclude the boundary, the OrEqualTo forms include it, and a component without it never matches.
    """
    sm = ctx.client("sagemaker")
    batch = ctx.unique_name("rb")
    by_rate: dict[float, str] = {}
    for rate in (1.5, 2.5, 3.5):
        name = ctx.unique_name("sim2real-behav-rate-")
        sm.create_trial_component(
            TrialComponentName=name,
            Parameters={"rate": {"NumberValue": rate}},
            Tags=[{"Key": _LABEL, "Value": batch}],
        )
        ctx.on_cleanup(
            _teardown(lambda n=name: sm.delete_trial_component(TrialComponentName=n), "ResourceNotFound")
        )
        by_rate[rate] = name
    bare = ctx.unique_name("sim2real-behav-rate-")
    sm.create_trial_component(TrialComponentName=bare, Tags=[{"Key": _LABEL, "Value": batch}])
    ctx.on_cleanup(
        _teardown(lambda: sm.delete_trial_component(TrialComponentName=bare), "ResourceNotFound")
    )

    everyone = set(by_rate.values()) | {bare}
    budget = _budget(ctx, 120.0, 60)
    indexed = _settled(lambda: _matching(sm, batch, []), everyone, budget)
    assert indexed == everyone, f"the batch tag found {sorted(indexed)!r}, expected {sorted(everyone)!r}"
    rated = set(by_rate.values())
    exists = [{"Name": "Parameters.rate", "Operator": "Exists"}]
    present = _settled(lambda: _matching(sm, batch, exists), rated, budget)
    assert present == rated, (
        f"rate Exists matched {sorted(present)!r}, expected the three rated components only"
    )

    cases = {
        "GreaterThan": {by_rate[3.5]},
        "GreaterThanOrEqualTo": {by_rate[2.5], by_rate[3.5]},
        "LessThan": {by_rate[1.5]},
        "LessThanOrEqualTo": {by_rate[1.5], by_rate[2.5]},
        "Equals": {by_rate[2.5]},
    }
    for op, expected in cases.items():
        bound = [{"Name": "Parameters.rate", "Operator": op, "Value": "2.5"}]
        got = _settled(lambda b=bound: _matching(sm, batch, b), expected, 30.0)
        assert got == expected, f"rate {op} 2.5 matched {sorted(got)!r}, expected {sorted(expected)!r}"

    described = sm.describe_trial_component(TrialComponentName=by_rate[2.5])["Parameters"]
    assert described == {"rate": {"NumberValue": 2.5}}, f"the 2.5 component describes {described!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
