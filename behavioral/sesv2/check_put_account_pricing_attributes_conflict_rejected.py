"""put-account-pricing-attributes-conflict-rejected."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-account-pricing-attributes-conflict-rejected"
GROUP = "concurrency"
SERVICES = ["sesv2"]

_PLANS = ["NONE", "ESSENTIALS", "PRO", "ENTERPRISE"]


# sweep:never — a commitment no API can cancel: an upgraded SES pricing plan applies at once, and a
# restore only stages the old plan for the next billing cycle.
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:ses-account", "sweep:never")
def run(ctx) -> None:
    """Two concurrent PutAccountPricingAttributes calls: at least one wins, any loser gets
    ConflictException, a winning upgrade lands on CurrentPlan and a winning downgrade on NextPlan.
    """
    ses = ctx.client("sesv2")
    account = ses.get_account()
    original_plan = account.get("PricingAttributes", {}).get("CurrentPlan", "NONE")
    candidates = [p for p in _PLANS if p != original_plan]
    plan_a, plan_b = candidates[0], candidates[1]

    def _revert():
        for _ in range(5):
            try:
                ses.put_account_pricing_attributes(Plan=original_plan)
                return
            except ClientError:
                time.sleep(3)

    ctx.on_cleanup(_revert)

    results: dict[str, tuple[str, str | None]] = {}
    barrier = threading.Barrier(2)

    def _racer(name: str, plan: str) -> None:
        barrier.wait(timeout=10)
        try:
            ses.put_account_pricing_attributes(Plan=plan)
            results[name] = ("success", None)
        except ClientError as exc:
            results[name] = ("error", exc.response["Error"]["Code"])

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(_racer, "a", plan_a),
            pool.submit(_racer, "b", plan_b),
        ]
        for f in futures:
            f.result()

    outcomes = list(results.values())
    successes = [o for o in outcomes if o[0] == "success"]
    unexpected = [o for o in outcomes if o[0] == "error" and o[1] != "ConflictException"]

    # AWS does not guarantee the conflict fires on every race: both writers can succeed.
    assert not unexpected, f"unexpected error code(s) from racers: {unexpected}"
    assert len(successes) >= 1, f"expected at least one racer to win, got: {results}"

    original_rank = _PLANS.index(original_plan)
    succeeded_plans = {
        plan for name, plan in (("a", plan_a), ("b", plan_b)) if results[name][0] == "success"
    }
    succeeded_upgrades = {p for p in succeeded_plans if _PLANS.index(p) > original_rank}
    succeeded_downgrades = succeeded_plans - succeeded_upgrades

    final_attrs = ses.get_account()["PricingAttributes"]
    current, next_plan = final_attrs.get("CurrentPlan"), final_attrs.get("NextPlan")

    if succeeded_upgrades:
        # A successful upgrade (a higher tier than original_plan) applies to CurrentPlan
        # immediately -- whichever of the successful upgrades landed last.
        assert current in succeeded_upgrades, (
            f"expected CurrentPlan in {succeeded_upgrades} after a winning upgrade, got "
            f"{current!r} (results={results})"
        )
    else:
        assert current == original_plan, (
            f"expected CurrentPlan to remain {original_plan} with no winning upgrade, got "
            f"{current!r} (results={results})"
        )

    if succeeded_downgrades:
        # A successful downgrade (including to NONE) is deferred: it stages on NextPlan for
        # the next billing cycle instead of taking effect immediately.
        assert next_plan in succeeded_downgrades, (
            f"expected NextPlan in {succeeded_downgrades} after a winning downgrade, got "
            f"{next_plan!r} (results={results})"
        )
    else:
        # Two winning upgrades may land in either order; a lower one that lands after a higher one
        # is a downgrade relative to it and stages on NextPlan.
        later_lower = {
            p for p in succeeded_upgrades
            if current in _PLANS and _PLANS.index(p) < _PLANS.index(current)
        }
        assert next_plan is None or next_plan in later_lower, (
            f"expected no scheduled NextPlan with no winning downgrade (or one of {later_lower} "
            f"when a lower winning upgrade landed after a higher one), got {next_plan!r} "
            f"(results={results})"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
