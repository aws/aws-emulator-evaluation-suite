"""delete-fca-policies-reports-associated-and-unknown-ids-as-failed."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-fca-policies-reports-associated-and-unknown-ids-as-failed"
GROUP = "partial-failure"
SERVICES = ["ec2"]

_POLICY_ID = re.compile(r"fcap-[a-f0-9]{17}")
_ASSOC_ID = re.compile(r"fcapassoc-[a-f0-9]{17}")
# Well formed against the model pattern, never minted by this run.
_UNKNOWN_POLICY = "fcap-0000000000000000f"


def _tag_spec(resource_type: str, name: str) -> list[dict]:
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "true"}]}]


def _new_policy(ctx, ec2, name: str) -> str:
    """A NAT gateway allocation policy with showback off, so it allocates nothing."""
    out = ec2.create_networking_flex_cost_allocation_policy(
        NetworkResourceType="natgw",
        NatFcaPolicyDocument={"ReportingGranularity": ["vpc"], "Dimensions": ["data-transfer"]},
        ShowBackEnabled=False,
        Description=name,
        TagSpecifications=_tag_spec("fca-policy", name),
    )
    policy_id = out["FcaPolicyId"]
    ctx.on_cleanup(lambda pid=policy_id: _delete_policy(ec2, pid))
    assert _POLICY_ID.fullmatch(policy_id), f"FcaPolicyId has an unexpected shape: {policy_id!r}"
    return policy_id


def _delete_policy(ec2, policy_id: str) -> None:
    """Delete one policy; a Failed entry other than the policy being gone raises."""
    out = ec2.delete_networking_flex_cost_allocation_policies(FcaPolicyIds=[policy_id])
    failed = [f for f in out.get("Failed", []) if f.get("FailureCode") != "ResourceNotFound"]
    if failed:
        raise AssertionError(f"policy {policy_id} was not deleted: {failed!r}")


def _disassociate(ec2, assoc_id: str) -> None:
    out = ec2.disassociate_networking_flex_cost_allocation_policy(FcaPolicyAssociationIds=[assoc_id])
    gone = ("InvalidResource",
            f"The association {assoc_id} does not exist or is not accessible to the caller.")
    failed = [f for f in out.get("FcaPolicyDisassociationFailures", [])
              if (f.get("FailureCode"), f.get("FailureReason")) != gone]
    if failed:
        raise AssertionError(f"association {assoc_id} was not removed: {failed!r}")


def _delete_vpc(ec2, vpc_id: str) -> None:
    try:
        ec2.delete_vpc(VpcId=vpc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


def _listed(ec2, policy_ids: list[str]) -> set[str]:
    pages = ec2.get_paginator("describe_networking_flex_cost_allocation_policies").paginate(
        Filters=[{"Name": "fca-policy-id", "Values": policy_ids}]
    )
    return {p["FcaPolicyId"] for page in pages for p in page.get("FlexCostAllocationPolicies", [])}


def _poll_listed(ec2, policy_ids: list[str], want: set[str], budget_s: float) -> set[str]:
    deadline = time.monotonic() + budget_s
    while True:
        seen = _listed(ec2, policy_ids)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"listed policies stayed {sorted(seen)!r}, expected {sorted(want)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """One DeleteNetworkingFlexCostAllocationPolicies call deletes the unassociated policy and
    reports the associated policy and an unknown id under Failed; the associated one survives.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/networking-flex-cost-allocation-work-with.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-fca-")
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 60.0))

    vpc_id = ec2.create_vpc(CidrBlock="10.71.0.0/24",
                            TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_vpc(ec2, vpc_id))

    held = _new_policy(ctx, ec2, name + "-held")
    free = _new_policy(ctx, ec2, name + "-free")
    _poll_listed(ec2, [held, free], {held, free}, budget)

    assoc = ec2.associate_networking_flex_cost_allocation_policy(
        FcaPolicyId=held,
        NetworkResourceScope={"ResourceType": "vpc", "ResourceIds": [vpc_id]},
    )
    made = assoc.get("FcaPolicyAssociations", [])
    assert assoc.get("FcaPolicyAssociationFailures", []) == [], (
        f"associating the policy with the check's own VPC failed: {assoc!r}"
    )
    assert [a.get("NetworkResourceId") for a in made] == [vpc_id], (
        f"expected one association naming the VPC, got {made!r}"
    )
    assoc_id = made[0]["FcaPolicyAssociationId"]
    ctx.on_cleanup(lambda: _disassociate(ec2, assoc_id))
    assert _ASSOC_ID.fullmatch(assoc_id), f"association id has an unexpected shape: {assoc_id!r}"

    out = ec2.delete_networking_flex_cost_allocation_policies(
        FcaPolicyIds=[held, free, _UNKNOWN_POLICY]
    )
    assert out.get("Successful", []) == [free], (
        f"only the unassociated policy may be deleted, Successful was {out.get('Successful')!r}"
    )
    failed = {f.get("ResourceId"): (f.get("FailureCode"), f.get("FailureReason"))
              for f in out.get("Failed", [])}
    assert set(failed) == {held, _UNKNOWN_POLICY}, (
        f"Failed must name the associated policy and the unknown id, got {failed!r}"
    )
    assert failed[held] == (
        "InvalidResourceState",
        f"The policy {held} has 1 active association(s). Remove all associations before deleting.",
    ), (
        f"the associated policy failed with {failed[held]!r}"
    )
    assert failed[_UNKNOWN_POLICY] == (
        "ResourceNotFound",
        f"The flex-cost-allocation-policy ID '{_UNKNOWN_POLICY}' does not exist",
    ), f"the unknown id failed with {failed[_UNKNOWN_POLICY]!r}"

    # Independent read: the refused policy still lists, the deleted one no longer does.
    _poll_listed(ec2, [held, free], {held}, budget)

    # Once its association is gone the same delete of the held policy succeeds.
    _disassociate(ec2, assoc_id)
    retry = ec2.delete_networking_flex_cost_allocation_policies(FcaPolicyIds=[held])
    assert retry.get("Successful", []) == [held] and retry.get("Failed", []) == [], (
        f"after disassociation the policy must delete cleanly, got {retry!r}"
    )
    _poll_listed(ec2, [held, free], set(), budget)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
