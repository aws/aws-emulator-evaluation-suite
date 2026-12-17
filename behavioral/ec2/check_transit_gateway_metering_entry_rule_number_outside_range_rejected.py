"""transit-gateway-metering-entry-rule-number-outside-range-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-metering-entry-rule-number-outside-range-rejected"
GROUP = "validation"
SERVICES = ["ec2"]

_LOWEST = 1
_HIGHEST = 32766


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _wait_for(read, done, what, budget_s=300.0):
    """Re-read until ``done(value)`` holds; raise naming ``what`` and the last value otherwise."""
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _ignore_missing(undo, *codes):
    """A teardown that treats only the resource's not-found ``codes`` as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _tgw_state(ec2, tgw_id):
    found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    return found[0]["State"] if found else None


def _policy_state(ec2, policy_id):
    try:
        found = ec2.describe_transit_gateway_metering_policies(
            TransitGatewayMeteringPolicyIds=[policy_id]
        )["TransitGatewayMeteringPolicies"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "InvalidTransitGatewayMeteringPolicyId.NotFound":
            return None
        raise
    return found[0]["State"] if found else None


def _delete_tgw(ec2, tgw_id):
    ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    _wait_for(lambda: _tgw_state(ec2, tgw_id), lambda s: s in (None, "deleted"),
              "transit gateway deletion", 600.0)


def _delete_policy(ec2, policy_id):
    ec2.delete_transit_gateway_metering_policy(TransitGatewayMeteringPolicyId=policy_id)
    _wait_for(lambda: _policy_state(ec2, policy_id), lambda s: s in (None, "deleted"),
              "metering policy deletion", 300.0)


def _rule_numbers(ec2, policy_id):
    entries = ec2.get_transit_gateway_metering_policy_entries(
        TransitGatewayMeteringPolicyId=policy_id
    )["TransitGatewayMeteringPolicyEntries"]
    return sorted(int(e["PolicyRuleNumber"]) for e in entries if e.get("State") != "deleted")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A metering policy entry takes a rule number from 1 to 32,766: both ends are accepted, while 0
    and 32,767 are refused with InvalidParameterValue and add no entry to the policy.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/create-metering-policy-entry.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-tgwrule-")

    tgw = ec2.create_transit_gateway(
        Description=label,
        TagSpecifications=[{"ResourceType": "transit-gateway",
                            "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}],
    )["TransitGateway"]
    tgw_id = tgw["TransitGatewayId"]
    ctx.on_cleanup(_ignore_missing(lambda t=tgw_id: _delete_tgw(ec2, t), "InvalidTransitGatewayID.NotFound"))
    assert tgw_id.startswith("tgw-"), f"transit gateway id has an unexpected shape: {tgw_id!r}"
    _wait_for(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "available", "transit gateway available", 600.0)

    policy = ec2.create_transit_gateway_metering_policy(
        TransitGatewayId=tgw_id,
        TagSpecifications=[{"ResourceType": "transit-gateway-metering-policy",
                            "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}],
    )["TransitGatewayMeteringPolicy"]
    policy_id = policy["TransitGatewayMeteringPolicyId"]
    ctx.on_cleanup(_ignore_missing(lambda p=policy_id: _delete_policy(ec2, p),
                                   "InvalidTransitGatewayMeteringPolicyId.NotFound"))
    assert policy_id.startswith("tgw-mp-"), f"metering policy id has an unexpected shape: {policy_id!r}"
    _wait_for(lambda: _policy_state(ec2, policy_id), lambda s: s == "available", "metering policy available")

    baseline = _rule_numbers(ec2, policy_id)

    for number in (_LOWEST, _HIGHEST):
        made = ec2.create_transit_gateway_metering_policy_entry(
            TransitGatewayMeteringPolicyId=policy_id, PolicyRuleNumber=number,
            DestinationCidrBlock="10.70.0.0/16", MeteredAccount="transit-gateway-owner",
        )["TransitGatewayMeteringPolicyEntry"]
        ctx.on_cleanup(_ignore_missing(
            lambda n=number: ec2.delete_transit_gateway_metering_policy_entry(
                TransitGatewayMeteringPolicyId=policy_id, PolicyRuleNumber=n),
            "InvalidTransitGatewayMeteringPolicyEntry.NotFound"))
        assert str(made["PolicyRuleNumber"]) == str(number), (
            f"entry created at rule {number} reports rule {made['PolicyRuleNumber']!r}")

    accepted = _wait_for(lambda: _rule_numbers(ec2, policy_id),
                         lambda r: {_LOWEST, _HIGHEST} <= set(r), "both boundary entries listed")

    for number in (_LOWEST - 1, _HIGHEST + 1):
        got = _refusal(lambda n=number: ec2.create_transit_gateway_metering_policy_entry(
            TransitGatewayMeteringPolicyId=policy_id, PolicyRuleNumber=n,
            DestinationCidrBlock="10.70.0.0/16", MeteredAccount="transit-gateway-owner",
        ))
        assert got == ("InvalidParameterValue", "Metering Policy Entry RuleNumber provided is out of valid range"), f"rule number {number} was refused with {got!r}"

    after = _rule_numbers(ec2, policy_id)
    assert after == accepted, f"refused entries changed the policy's rule numbers from {accepted!r} to {after!r}"
    assert set(after) - set(baseline) == {_LOWEST, _HIGHEST}, (
        f"entries added beyond the two accepted boundaries: baseline {baseline!r}, now {after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
