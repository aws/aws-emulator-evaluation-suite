"""update-sampling-rule-boost-max-rate-above-one-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-sampling-rule-boost-max-rate-above-one-rejected'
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


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the update was accepted instead of refused: {answer!r}")


def _stored_boost(xray, name: str, want: dict, budget_s: float = 60.0):
    """The rule's stored SamplingRateBoost, read until it equals ``want`` or the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        boost = "rule not listed"
        for page in xray.get_paginator("get_sampling_rules").paginate():
            for rec in page["SamplingRuleRecords"]:
                if rec["SamplingRule"]["RuleName"] == name:
                    boost = rec["SamplingRule"].get("SamplingRateBoost")
        if boost == want or time.monotonic() > deadline:
            return boost
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A sampling rate boost MaxRate of 1.01 is refused past its maximum of 1 and the rule keeps
    its stored boost, while the in-range 0.5 on the same rule is stored and read back.
    """
    xray = ctx.client("xray")
    name = ctx.unique_name("sim2real-xr-")[:32]
    service = ctx.unique_name("sim2real-behav-xray-")

    xray.create_sampling_rule(
        SamplingRule={
            "RuleName": name, "ResourceARN": "*", "Priority": 9400, "FixedRate": 0.05,
            "ReservoirSize": 0, "ServiceName": service, "ServiceType": "*", "Host": "*",
            "HTTPMethod": "GET", "URLPath": "/boost-ceiling", "Version": 1,
            "SamplingRateBoost": {"MaxRate": 1.0, "CooldownWindowMinutes": 3},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: xray.delete_sampling_rule(RuleName=name),
                             "InvalidRequestException"))

    at_max = {"MaxRate": 1.0, "CooldownWindowMinutes": 3}
    seen = _stored_boost(xray, name, at_max)
    assert seen == at_max, f"the created rule's boost read back as {seen!r}, expected {at_max!r}"

    code, message = _refusal(lambda: xray.update_sampling_rule(SamplingRuleUpdate={
        "RuleName": name, "SamplingRateBoost": {"MaxRate": 1.01, "CooldownWindowMinutes": 7},
    }))
    assert code == "ValidationException", f"MaxRate 1.01 was refused with {code!r}"
    expected = (
        "1 validation error detected: Value '1.01' at "
        "'samplingRuleUpdate.samplingRateBoost.maxRate' failed to satisfy constraint: "
        "Member must have value less than or equal to 1"
    )
    assert message == expected, f"MaxRate 1.01 was refused with message {message!r}"

    after_refusal = _stored_boost(xray, name, at_max)
    assert after_refusal == at_max, (
        f"after the refused update the stored boost is {after_refusal!r}, expected {at_max!r}"
    )

    half = {"MaxRate": 0.5, "CooldownWindowMinutes": 7}
    record = xray.update_sampling_rule(
        SamplingRuleUpdate={"RuleName": name, "SamplingRateBoost": half}
    )["SamplingRuleRecord"]
    echoed = record["SamplingRule"].get("SamplingRateBoost")
    assert echoed == half, f"the in-range update answered with boost {echoed!r}, expected {half!r}"
    stored = _stored_boost(xray, name, half)
    assert stored == half, f"the in-range update stored boost {stored!r}, expected {half!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
