"""transit-gateway-metering-entry-duplicate-rule-number-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-metering-entry-duplicate-rule-number-rejected"
GROUP = "validation"
SERVICES = ["ec2"]

_TAKEN = 250
_FREE = 251


def _refused(send):
    """Return the ``(code, message)`` the request is refused with; raise when it is accepted."""
    try:
        reply = send()
    except ClientError as err:
        detail = err.response["Error"]
        return detail["Code"], detail["Message"]
    raise AssertionError(f"expected a refusal, the request was accepted: {reply!r}")


def _until(probe, ok, label, limit_s=300.0):
    """Probe until ``ok`` accepts the answer; raise with the last answer when ``limit_s`` passes."""
    stop = time.monotonic() + limit_s
    while True:
        answer = probe()
        if ok(answer):
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached in {limit_s:.0f}s, last answer {answer!r}")
        time.sleep(2)


def _gone_ok(undo, *missing):
    """Wrap ``undo`` so only a ``missing`` code counts as already deleted; anything else raises."""

    def call():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in missing:
                raise

    return call


def _gateway(ec2, tgw_id):
    rows = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    return rows[0]["State"] if rows else None


def _policy(ec2, policy_id):
    try:
        rows = ec2.describe_transit_gateway_metering_policies(
            TransitGatewayMeteringPolicyIds=[policy_id]
        )["TransitGatewayMeteringPolicies"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "InvalidTransitGatewayMeteringPolicyId.NotFound":
            return None
        raise
    return rows[0]["State"] if rows else None


def _entries(ec2, policy_id):
    """Live entries of the policy, keyed by rule number."""
    rows = ec2.get_transit_gateway_metering_policy_entries(
        TransitGatewayMeteringPolicyId=policy_id
    )["TransitGatewayMeteringPolicyEntries"]
    return {int(r["PolicyRuleNumber"]): r for r in rows if r.get("State") != "deleted"}


def _drop_gateway(ec2, tgw_id):
    ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    _until(lambda: _gateway(ec2, tgw_id), lambda s: s in (None, "deleted"), "gateway deleted", 600.0)


def _drop_policy(ec2, policy_id):
    ec2.delete_transit_gateway_metering_policy(TransitGatewayMeteringPolicyId=policy_id)
    _until(lambda: _policy(ec2, policy_id), lambda s: s in (None, "deleted"), "policy deleted")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rule number already held by an entry of the policy is refused for a second entry, which
    leaves the first entry's metered account unchanged; the next free number is accepted.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/create-metering-policy-entry.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-tgwdup-")
    tags_for = [{"Key": "Name", "Value": marker}, {"Key": "sim2real", "Value": CHECK}]

    tgw_id = ec2.create_transit_gateway(
        Description=marker,
        TagSpecifications=[{"ResourceType": "transit-gateway", "Tags": tags_for}],
    )["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(_gone_ok(lambda t=tgw_id: _drop_gateway(ec2, t), "InvalidTransitGatewayID.NotFound"))
    assert tgw_id.startswith("tgw-"), f"unexpected transit gateway id shape {tgw_id!r}"
    _until(lambda: _gateway(ec2, tgw_id), lambda s: s == "available", "gateway available", 600.0)

    policy_id = ec2.create_transit_gateway_metering_policy(
        TransitGatewayId=tgw_id,
        TagSpecifications=[{"ResourceType": "transit-gateway-metering-policy", "Tags": tags_for}],
    )["TransitGatewayMeteringPolicy"]["TransitGatewayMeteringPolicyId"]
    ctx.on_cleanup(_gone_ok(lambda p=policy_id: _drop_policy(ec2, p),
                            "InvalidTransitGatewayMeteringPolicyId.NotFound"))
    assert policy_id.startswith("tgw-mp-"), f"unexpected metering policy id shape {policy_id!r}"
    _until(lambda: _policy(ec2, policy_id), lambda s: s == "available", "policy available")

    def _create(number, payer):
        return ec2.create_transit_gateway_metering_policy_entry(
            TransitGatewayMeteringPolicyId=policy_id, PolicyRuleNumber=number,
            SourceCidrBlock="10.80.0.0/16", MeteredAccount=payer,
        )

    def _forget(number):
        ctx.on_cleanup(_gone_ok(
            lambda n=number: ec2.delete_transit_gateway_metering_policy_entry(
                TransitGatewayMeteringPolicyId=policy_id, PolicyRuleNumber=n),
            "InvalidTransitGatewayMeteringPolicyEntry.NotFound"))

    _create(_TAKEN, "transit-gateway-owner")
    _forget(_TAKEN)
    first = _until(lambda: _entries(ec2, policy_id), lambda e: _TAKEN in e, "first entry listed")
    assert first[_TAKEN]["MeteredAccount"] == "transit-gateway-owner", (
        f"first entry lists metered account {first[_TAKEN]['MeteredAccount']!r}")

    got = _refused(lambda: _create(_TAKEN, "destination-attachment-owner"))
    assert got == ("InvalidParameterValue", "Metering Policy Entry RuleNumber provided already exists"), f"a second entry at rule {_TAKEN} was refused with {got!r}"

    held = _entries(ec2, policy_id)
    assert held[_TAKEN]["MeteredAccount"] == "transit-gateway-owner", (
        f"the refused duplicate changed rule {_TAKEN}'s metered account to {held[_TAKEN]['MeteredAccount']!r}")

    _create(_FREE, "destination-attachment-owner")
    _forget(_FREE)
    both = _until(lambda: _entries(ec2, policy_id), lambda e: _FREE in e, "neighbour entry listed")
    assert both[_FREE]["MeteredAccount"] == "destination-attachment-owner", (
        f"rule {_FREE} lists metered account {both[_FREE]['MeteredAccount']!r}")
    assert both[_TAKEN]["MeteredAccount"] == "transit-gateway-owner", (
        f"rule {_TAKEN} now lists {both[_TAKEN]['MeteredAccount']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
