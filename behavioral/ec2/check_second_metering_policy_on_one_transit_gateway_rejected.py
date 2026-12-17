"""second-metering-policy-on-one-transit-gateway-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-metering-policy-on-one-transit-gateway-rejected"
GROUP = "transit-gateway-metering"
SERVICES = ["ec2"]

POLICY_GONE = "InvalidTransitGatewayMeteringPolicyId.NotFound"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the resource's own not-found raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """(Code, Message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _deadline_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _await(read, done, label: str, budget_s: float):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    stop = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached within {budget_s:.0f}s, last read {seen!r}")
        time.sleep(2.0)


def _await_removed(read_state, gone_code: str, label: str, budget_s: float = 480.0) -> None:
    """Poll a deleted resource until it reads ``deleted`` or answers its not-found code."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            state = read_state()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == gone_code:
                return
            raise
        if state in (None, "deleted"):
            return
        if time.monotonic() > stop:
            raise AssertionError(f"{label} still {state!r} after {budget_s:.0f}s of waiting")
        time.sleep(2.0)


def _while_busy(call, attempts: int = 10):
    """Repeat ``call`` while a dependent is still going away, with capped backoff."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            busy = exc.response["Error"]["Code"] in ("IncorrectState", "DependencyViolation")
            if not busy or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _shaped(value: str, prefix: str) -> str:
    """``value`` is an EC2 resource id: ``prefix``, a hyphen and 17 lowercase hex digits."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[0-9a-f]{{17}}", value), (
        f"the returned id {value!r} is not of the form {prefix}-<17 hex digits>"
    )
    return value


def _labels(rtype: str, name: str) -> list[dict]:
    return [{"ResourceType": rtype,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": name}]}]


def _policy_state(ec2, policy_id: str):
    found = ec2.describe_transit_gateway_metering_policies(
        TransitGatewayMeteringPolicyIds=[policy_id])["TransitGatewayMeteringPolicies"]
    return found[0]["State"] if found else None


def _live_policies_of(ec2, tgw_id: str) -> list[str]:
    """Ids of every policy on ``tgw_id`` not yet deleted, read across all pages."""
    ids, token = [], None
    while True:
        page = ec2.describe_transit_gateway_metering_policies(**({"NextToken": token} if token else {}))
        ids += [p["TransitGatewayMeteringPolicyId"] for p in page["TransitGatewayMeteringPolicies"]
                if p["TransitGatewayId"] == tgw_id and p["State"] not in ("deleting", "deleted")]
        token = page.get("NextToken")
        if not token:
            return sorted(ids)


def _make_policy(ctx, ec2, tgw_id: str, name: str) -> str:
    policy_id = ec2.create_transit_gateway_metering_policy(
        TransitGatewayId=tgw_id, TagSpecifications=_labels("transit-gateway-metering-policy", name),
    )["TransitGatewayMeteringPolicy"]["TransitGatewayMeteringPolicyId"]

    def drop() -> None:
        ec2.delete_transit_gateway_metering_policy(TransitGatewayMeteringPolicyId=policy_id)
        _await_removed(lambda: _policy_state(ec2, policy_id), POLICY_GONE, "metering policy")

    ctx.on_cleanup(_teardown(drop, POLICY_GONE))
    _shaped(policy_id, "tgw-mp")
    _await(lambda: _policy_state(ec2, policy_id), lambda s: s == "available",
           "metering policy available", _deadline_s(ctx, 300.0))
    return policy_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A transit gateway holds one metering policy: a second CreateTransitGatewayMeteringPolicy is
    refused with MeteringPolicyLimitExceeded and adds nothing, and succeeds once the first is deleted.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/metering-policy.html"""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-mpone-")

    tgw_id = ec2.create_transit_gateway(
        Description=name, TagSpecifications=_labels("transit-gateway", name)
    )["TransitGateway"]["TransitGatewayId"]

    def drop_gateway() -> None:
        _while_busy(lambda: ec2.delete_transit_gateway(TransitGatewayId=tgw_id))
        _await_removed(
            lambda: next(iter(ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]),
                         {}).get("State"),
            "InvalidTransitGatewayID.NotFound", "transit gateway")

    ctx.on_cleanup(_teardown(drop_gateway, "InvalidTransitGatewayID.NotFound"))
    _shaped(tgw_id, "tgw")
    _await(lambda: ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"][0]["State"],
           lambda s: s == "available", "transit gateway available", _deadline_s(ctx, 480.0))

    first = _make_policy(ctx, ec2, tgw_id, name)
    assert _live_policies_of(ec2, tgw_id) == [first], "the first policy is not the gateway's only policy"

    got = _refusal(lambda: ec2.create_transit_gateway_metering_policy(
        TransitGatewayId=tgw_id, TagSpecifications=_labels("transit-gateway-metering-policy", name)))
    want = ("MeteringPolicyLimitExceeded", "Metering Policy already exists for this Transit gateway")
    assert got == want, f"a second metering policy on one gateway answered {got!r}, expected {want!r}"
    after = _live_policies_of(ec2, tgw_id)
    assert after == [first], f"after the refusal the gateway holds {len(after)} live policies, expected the first only"

    ec2.delete_transit_gateway_metering_policy(TransitGatewayMeteringPolicyId=first)
    _await_removed(lambda: _policy_state(ec2, first), POLICY_GONE, "first metering policy",
                   _deadline_s(ctx, 300.0))
    second = _make_policy(ctx, ec2, tgw_id, name)
    assert second != first, "the replacement policy reused the deleted policy's id"
    final = _live_policies_of(ec2, tgw_id)
    assert final == [second], f"after the replacement the gateway holds {len(final)} live policies, expected one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
