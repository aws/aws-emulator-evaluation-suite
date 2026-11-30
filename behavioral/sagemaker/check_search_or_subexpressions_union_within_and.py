"""search-or-subexpressions-union-within-and."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-or-subexpressions-union-within-and"
GROUP = "search"
SERVICES = ["sagemaker"]

_GROUP_TAG = "probe-cohort"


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


def _names(sm, expression: dict) -> set[str]:
    """Every experiment name the expression selects, across pages."""
    found: set[str] = set()
    kwargs = {"Resource": "Experiment", "SearchExpression": expression}
    while True:
        page = sm.search(**kwargs)
        found |= {r["Experiment"]["ExperimentName"] for r in page["Results"]}
        if not page.get("NextToken"):
            return found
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
    """An Or sub-expression selects the union of its filters while the enclosing expression's
    filters still apply to every result, and the outer Or turns the whole expression into a union.
    """
    sm = ctx.client("sagemaker")
    cohort = ctx.unique_name("oc")
    names = {}
    for label in ("alpha", "beta", "gamma"):
        name = ctx.unique_name(f"sim2real-behav-{label}-")
        sm.create_experiment(
            ExperimentName=name,
            DisplayName=f"{cohort}-{label}",
            Tags=[{"Key": _GROUP_TAG, "Value": cohort}],
        )
        ctx.on_cleanup(_teardown(lambda n=name: sm.delete_experiment(ExperimentName=n), "ResourceNotFound"))
        names[label] = name
    outsider = ctx.unique_name("sim2real-behav-delta-")
    sm.create_experiment(ExperimentName=outsider, DisplayName=f"{cohort}-alpha")
    ctx.on_cleanup(_teardown(lambda: sm.delete_experiment(ExperimentName=outsider), "ResourceNotFound"))

    in_cohort = {"Name": f"Tags.{_GROUP_TAG}", "Operator": "Equals", "Value": cohort}
    budget = _budget(ctx, 120.0, 60)

    def shown_as(label: str) -> dict:
        return {"Name": "DisplayName", "Operator": "Equals", "Value": f"{cohort}-{label}"}

    wanted = set(names.values())
    seen = _settled(lambda: _names(sm, {"Filters": [in_cohort]}), wanted, budget)
    assert seen == wanted, f"the cohort tag found {sorted(seen)!r}, expected {sorted(wanted)!r}"
    alphas = {names["alpha"], outsider}
    shown = _settled(lambda: _names(sm, {"Filters": [shown_as("alpha")]}), alphas, budget)
    assert shown == alphas, f"display name alpha found {sorted(shown)!r}, expected {sorted(alphas)!r}"

    either = {"Operator": "Or", "Filters": [shown_as("alpha"), shown_as("beta")]}
    pair = {names["alpha"], names["beta"]}
    scoped = _settled(
        lambda: _names(sm, {"Filters": [in_cohort], "SubExpressions": [either]}), pair, budget
    )
    assert scoped == pair, (
        f"cohort AND (alpha OR beta) gave {sorted(scoped)!r}; the untagged alpha twin and gamma "
        "must be excluded"
    )

    trio = {names["alpha"], names["beta"], outsider}
    unscoped = _settled(lambda: _names(sm, {"SubExpressions": [either]}), trio, budget)
    assert unscoped == trio, (
        f"(alpha OR beta) alone gave {sorted(unscoped)!r}, expected both alphas and beta"
    )

    four = trio | {names["gamma"]}
    union = _settled(
        lambda: _names(
            sm, {"Operator": "Or", "Filters": [shown_as("gamma")], "SubExpressions": [either]}
        ),
        four,
        budget,
    )
    assert union == four, f"gamma OR (alpha OR beta) gave {sorted(union)!r}, expected all four experiments"

    both = _names(sm, {"Filters": [in_cohort, shown_as("alpha"), shown_as("beta")]})
    assert both == set(), f"a display name equal to two values at once matched {sorted(both)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
