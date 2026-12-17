"""update-sampling-rule-without-boost-clears-stored-boost."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-sampling-rule-without-boost-clears-stored-boost'
GROUP = 'sampling-rules'
SERVICES = ['xray']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own_rule(xray, name: str, settled, budget_s: float = 60.0) -> dict:
    """The listed rule named ``name``, read until ``settled(rule)`` holds or the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        found: dict = {}
        for page in xray.get_paginator("get_sampling_rules").paginate():
            for rec in page["SamplingRuleRecords"]:
                if rec["SamplingRule"]["RuleName"] == name:
                    found = rec["SamplingRule"]
        if (found and settled(found)) or time.monotonic() > deadline:
            return found
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An UpdateSamplingRule that names only the fixed rate removes the rule's sampling rate boost:
    the stored rule lists the new rate and no boost, while its other match fields stay as created.
    """
    xray = ctx.client("xray")
    name = ctx.unique_name("sim2real-xc-")[:32]
    service = ctx.unique_name("sim2real-behav-xray-")

    xray.create_sampling_rule(
        SamplingRule={
            "RuleName": name, "ResourceARN": "*", "Priority": 9450, "FixedRate": 0.05,
            "ReservoirSize": 2, "ServiceName": service, "ServiceType": "*", "Host": "*",
            "HTTPMethod": "PUT", "URLPath": "/boost-dropped", "Version": 1,
            "SamplingRateBoost": {"MaxRate": 0.4, "CooldownWindowMinutes": 2},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: xray.delete_sampling_rule(RuleName=name),
                             "InvalidRequestException"))

    boost = {"MaxRate": 0.4, "CooldownWindowMinutes": 2}
    created = _own_rule(xray, name, lambda r: r.get("SamplingRateBoost") == boost)
    assert created.get("SamplingRateBoost") == boost, (
        f"the created rule read back with boost {created.get('SamplingRateBoost')!r}, "
        f"expected {boost!r}"
    )

    xray.update_sampling_rule(SamplingRuleUpdate={"RuleName": name, "FixedRate": 0.25})

    updated = _own_rule(xray, name, lambda r: r.get("FixedRate") == 0.25)
    assert updated.get("FixedRate") == 0.25, (
        f"the stored fixed rate is {updated.get('FixedRate')!r} after updating it to 0.25"
    )
    assert "SamplingRateBoost" not in updated, (
        f"the rule still stores boost {updated.get('SamplingRateBoost')!r} after an update "
        "that did not name it"
    )
    kept = {k: updated.get(k) for k in ("ReservoirSize", "HTTPMethod", "URLPath", "ServiceName")}
    want = {"ReservoirSize": 2, "HTTPMethod": "PUT", "URLPath": "/boost-dropped",
            "ServiceName": service}
    assert kept == want, f"the update changed unnamed match fields: {kept!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
