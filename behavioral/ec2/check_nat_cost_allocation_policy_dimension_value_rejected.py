"""nat-cost-allocation-policy-dimension-value-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nat-cost-allocation-policy-dimension-value-rejected"
GROUP = "error-semantics"
SERVICES = ["ec2"]

_NOT_FOUND = "InvalidFlexCostAllocationPolicyID.NotFound"
_ALLOWED = ("data-transfer", "data-processing")


def _refusal(fn):
    """The (code, message) of the ClientError ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _dimension_messages(value: str) -> set[str]:
    """The refusal text for ``value``; AWS lists the two allowed dimensions in either order."""
    head = (
        "Value for parameter 'NatFcaPolicyDocument' is not valid. "
        f"Reason: Invalid dimension for NAT: '{value}'. Allowed: "
    )
    first, second = _ALLOWED
    return {f"{head}[{first}, {second}]", f"{head}[{second}, {first}]"}


def _natgw_policies(ec2) -> list[dict]:
    pages = ec2.get_paginator("describe_networking_flex_cost_allocation_policies").paginate(
        Filters=[{"Name": "network-resource-type", "Values": ["natgw"]}]
    )
    return [p for page in pages for p in page["FlexCostAllocationPolicies"]]


def _delete_policy(ec2, policy_id: str) -> None:
    """Delete the policy unless a read already finds it gone; a failed delete raises."""
    try:
        ec2.describe_networking_flex_cost_allocation_policies(FcaPolicyIds=[policy_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _NOT_FOUND:
            return
        raise
    out = ec2.delete_networking_flex_cost_allocation_policies(FcaPolicyIds=[policy_id])
    if policy_id not in out.get("Successful", []):
        raise AssertionError(f"policy delete did not succeed: {out.get('Failed')!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A NAT gateway cost allocation policy takes only data-transfer and data-processing as
    dimensions: another value or a miscased one is refused and stores nothing, the legal one
    is stored as sent, and the deleted policy no longer reads."""
    ec2 = ctx.client("ec2")

    def create(description: str, dimension: str):
        return ec2.create_networking_flex_cost_allocation_policy(
            NetworkResourceType="natgw",
            NatFcaPolicyDocument={"ReportingGranularity": ["vpc"], "Dimensions": [dimension]},
            Description=description,
            TagSpecifications=[
                {"ResourceType": "fca-policy", "Tags": [{"Key": "sim2real", "Value": description}]}
            ],
        )

    rejected_desc = ctx.unique_name("sim2real-behav-fca-bad-")
    for bad in ("data-storage", "Data-Processing"):
        code, message = _refusal(lambda bad=bad: create(rejected_desc, bad))
        assert code == "InvalidParameterValue", f"dimension {bad!r} refused with {code!r}"
        assert message in _dimension_messages(bad), (
            f"dimension {bad!r} refused with message {message!r}"
        )

    accepted_desc = ctx.unique_name("sim2real-behav-fca-ok-")
    policy_id = create(accepted_desc, "data-processing")["FcaPolicyId"]
    ctx.on_cleanup(lambda pid=policy_id: _delete_policy(ec2, pid))
    assert policy_id.startswith("fcap-") and len(policy_id) == 22, (
        f"policy id has shape {len(policy_id)} chars, prefix {policy_id[:5]!r}"
    )

    read = ec2.describe_networking_flex_cost_allocation_policies(FcaPolicyIds=[policy_id])
    policies = read["FlexCostAllocationPolicies"]
    assert len(policies) == 1, f"reading the created policy returned {len(policies)} entries"
    doc = policies[0].get("NatFcaPolicyDocument") or {}
    assert doc.get("Dimensions") == ["data-processing"], (
        f"stored dimensions are {doc.get('Dimensions')!r}, expected ['data-processing']"
    )
    assert policies[0].get("NetworkResourceType") == "natgw", (
        f"stored resource type is {policies[0].get('NetworkResourceType')!r}"
    )
    assert policies[0].get("Description") == accepted_desc, "stored description differs from the one sent"

    listed = _natgw_policies(ec2)
    found = [p for p in listed if p.get("Description") == accepted_desc]
    assert [p.get("FcaPolicyId") for p in found] == [policy_id], (
        f"listing natgw policies found {len(found)} entries with the accepted description"
    )
    stored = [p for p in listed if p.get("Description") == rejected_desc]
    assert stored == [], f"a refused create stored {len(stored)} policy(ies)"

    gone = ec2.delete_networking_flex_cost_allocation_policies(FcaPolicyIds=[policy_id])
    assert gone.get("Successful") == [policy_id], (
        f"delete reported successful {len(gone.get('Successful', []))} id(s), "
        f"failed {gone.get('Failed')!r}"
    )
    code, message = _refusal(
        lambda: ec2.describe_networking_flex_cost_allocation_policies(FcaPolicyIds=[policy_id])
    )
    assert code == _NOT_FOUND, f"reading the deleted policy gave {code!r}"
    assert message == f"The flex-cost-allocation-policy ID '{policy_id}' does not exist", (
        f"reading the deleted policy gave message {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
