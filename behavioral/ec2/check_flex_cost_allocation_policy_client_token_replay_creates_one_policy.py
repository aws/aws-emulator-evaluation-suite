"""flex-cost-allocation-policy-client-token-replay-creates-one-policy."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flex-cost-allocation-policy-client-token-replay-creates-one-policy"
GROUP = "idempotency"
SERVICES = ["ec2"]

_DOCUMENT = {"ReportingGranularity": ["vpc"], "Dimensions": ["data-transfer", "data-processing"]}


def _own_policies(ec2, description):
    """Every policy in the Region whose Description is this run's, read across all pages."""
    found, token = [], None
    while True:
        kwargs = {"MaxResults": 100, "Filters": [{"Name": "network-resource-type", "Values": ["natgw"]}]}
        if token:
            kwargs["NextToken"] = token
        page = ec2.describe_networking_flex_cost_allocation_policies(**kwargs)
        found += [p for p in page.get("FlexCostAllocationPolicies", []) if p.get("Description") == description]
        token = page.get("NextToken")
        if not token:
            return found


def _delete_policy(ec2, policy_id):
    ec2.delete_networking_flex_cost_allocation_policies(FcaPolicyIds=[policy_id])


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating CreateNetworkingFlexCostAllocationPolicy with one ClientToken and the same
    parameters returns the first policy's id and leaves exactly one policy behind.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-fca-")
    description = f"{name} natgw by vpc"
    token = str(uuid.uuid4())
    request = {
        "NetworkResourceType": "natgw",
        "NatFcaPolicyDocument": _DOCUMENT,
        "Description": description,
        "ClientToken": token,
        "TagSpecifications": [{"ResourceType": "fca-policy",
                               "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": name}]}],
    }
    first = ec2.create_networking_flex_cost_allocation_policy(**request)
    policy_id = first["FcaPolicyId"]
    ctx.on_cleanup(lambda pid=policy_id: _delete_policy(ec2, pid))
    assert re.fullmatch(r"fcap-[a-f0-9]{17}", policy_id), f"policy id {policy_id!r} is off its pattern"
    assert re.fullmatch(
        rf"arn:[^:]+:ec2:{re.escape(ctx.region)}:{ctx.account}:fca-policy/{policy_id}", first["FcaPolicyArn"]
    ), f"policy ARN {first['FcaPolicyArn']!r} does not name {policy_id!r}"

    try:
        second = ec2.create_networking_flex_cost_allocation_policy(**request)
    except ClientError as exc:
        raise AssertionError(f"the identical retry was refused: {exc.response['Error']!r}")
    if second.get("FcaPolicyId") != policy_id:
        ctx.on_cleanup(lambda pid=second.get("FcaPolicyId"): _delete_policy(ec2, pid))
    assert second["FcaPolicyId"] == policy_id, (
        f"the retry returned {second['FcaPolicyId']!r}, not the first call's policy"
    )
    assert second["FcaPolicyArn"] == first["FcaPolicyArn"], "the retry returned another ARN"

    deadline = time.monotonic() + 60
    while True:
        own = _own_policies(ec2, description)
        if own:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the created policy never appeared in DescribeNetworkingFlexCostAllocationPolicies")
        time.sleep(2)
    ids = sorted(p["FcaPolicyId"] for p in own)
    assert ids == [policy_id], f"after two identical creates the Region holds {ids!r}"
    # Further reads let a late duplicate surface before the count is taken as final.
    for _ in range(5):
        time.sleep(2)
        own = _own_policies(ec2, description)
        ids = sorted(p["FcaPolicyId"] for p in own)
        assert ids == [policy_id], f"a later read of the Region holds {ids!r}"
    policy = own[0]
    assert policy["NetworkResourceType"] == "natgw", f"resource type read back {policy['NetworkResourceType']!r}"
    doc = policy.get("NatFcaPolicyDocument") or {}
    assert doc.get("ReportingGranularity") == ["vpc"], f"granularity read back {doc!r}"
    assert sorted(doc.get("Dimensions", [])) == ["data-processing", "data-transfer"], f"dimensions read back {doc!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
