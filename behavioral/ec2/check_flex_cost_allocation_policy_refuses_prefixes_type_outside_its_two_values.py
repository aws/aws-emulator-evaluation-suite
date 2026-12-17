"""flex-cost-allocation-policy-refuses-prefixes-type-outside-its-two-values."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flex-cost-allocation-policy-refuses-prefixes-type-outside-its-two-values"
GROUP = "validation"
SERVICES = ["ec2"]

_NOT_ALLOWED = "Value for parameter 'PrefixesType' is not valid. Allowed: source-prefixes, destination-prefixes"


def _delete_policy(ec2, policy_id: str) -> None:
    """Delete one policy; a failure other than not-found, reported in Failed, raises."""
    out = ec2.delete_networking_flex_cost_allocation_policies(FcaPolicyIds=[policy_id])
    if policy_id in out.get("Successful", []):
        return
    codes = [f.get("FailureCode") for f in out.get("Failed", [])]
    if codes != ["ResourceNotFound"]:
        raise AssertionError(f"policy delete did not succeed: failure codes {codes!r}")


def _listed(ec2, policy_id: str) -> list[dict]:
    try:
        resp = ec2.describe_networking_flex_cost_allocation_policies(FcaPolicyIds=[policy_id])
    except ClientError as exc:
        return [{"error": (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))}]
    return resp.get("FlexCostAllocationPolicies", [])


def _named(ec2, name: str) -> list[str]:
    """Ids of the EC2 policies tagged Name=name, over every page."""
    ids, token = [], None
    for _ in range(20):
        kwargs = {"Filters": [{"Name": "network-resource-type", "Values": ["ec2"]}]}
        if token:
            kwargs["NextToken"] = token
        page = ec2.describe_networking_flex_cost_allocation_policies(**kwargs)
        for p in page.get("FlexCostAllocationPolicies", []):
            if {"Key": "Name", "Value": name} in p.get("Tags", []):
                ids.append(p["FcaPolicyId"])
        token = page.get("NextToken")
        if not token:
            return ids
    raise AssertionError("policy listing did not end within 20 pages")


def _poll(read, done, what: str, budget_s: float = 90.0):
    """Re-read until ``done(value)``, then return the value; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read held {len(value)} entries")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CIDR-granularity EC2 cost allocation policy is created with PrefixesType source-prefixes; any
    other PrefixesType, a short word or a long value alike, gets the same enum refusal and creates none.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-fcapt-")

    def create(prefixes_type: str):
        return ec2.create_networking_flex_cost_allocation_policy(
            NetworkResourceType="ec2",
            InstanceFcaPolicyDocument={
                "ReportingGranularity": ["cidr"],
                "Dimensions": ["data-transfer"],
                "CidrRangeSpecifications": {
                    "PrefixesType": prefixes_type,
                    "Prefixes": [{"CidrLabel": "documentation-net", "CidrRange": "198.51.100.0/24"}],
                },
            },
            Description=name,
            TagSpecifications=[{"ResourceType": "fca-policy", "Tags": [{"Key": "Name", "Value": name}]}],
        )

    def refused(prefixes_type: str) -> tuple[str, str]:
        try:
            made = create(prefixes_type)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        ctx.on_cleanup(lambda pid=made["FcaPolicyId"]: _delete_policy(ec2, pid))
        raise AssertionError(f"PrefixesType of {len(prefixes_type)} characters was accepted")

    created = create("source-prefixes")
    policy_id = created["FcaPolicyId"]
    ctx.on_cleanup(lambda: _delete_policy(ec2, policy_id))
    assert re.fullmatch(r"fcap-[a-f0-9]{17}", policy_id), f"policy id of length {len(policy_id)} is not fcap- and 17 hex"

    listed = _poll(lambda: _listed(ec2, policy_id), lambda v: len(v) == 1 and "error" not in v[0], "policy listed")
    assert listed[0].get("FcaPolicyId") == policy_id, "describe returned a different policy id"
    spec = listed[0].get("InstanceFcaPolicyDocument", {}).get("CidrRangeSpecifications", {})
    assert spec.get("PrefixesType") == "source-prefixes", f"stored CIDR specification is {spec!r}"

    short = refused("destination")
    assert short == ("InvalidParameterValue", _NOT_ALLOWED), f"PrefixesType 'destination' gave {short!r}"
    at_bound = refused("p" * 64)
    assert at_bound == ("InvalidParameterValue", _NOT_ALLOWED), f"64-character PrefixesType gave {at_bound!r}"
    over = refused("p" * 65)
    assert over == ("InvalidParameterValue", _NOT_ALLOWED), f"65-character PrefixesType gave {over!r}"

    mine = _named(ec2, name)
    assert mine == [policy_id], f"expected only the accepted policy under this name, got {len(mine)} policies"

    _delete_policy(ec2, policy_id)
    after = _poll(lambda: _listed(ec2, policy_id), lambda v: not v or "error" in v[0], "policy gone")
    gone = ("InvalidFlexCostAllocationPolicyID.NotFound", f"The flex-cost-allocation-policy ID '{policy_id}' does not exist")
    assert after == [{"error": gone}], f"describe of the deleted policy gave codes {[e.get('error', ('listed',))[0] for e in after]!r}"
    again = ec2.delete_networking_flex_cost_allocation_policies(FcaPolicyIds=[policy_id])
    failed = [(f.get("ResourceId"), f.get("FailureCode"), f.get("FailureReason")) for f in again.get("Failed", [])]
    expected_failure = (policy_id, "ResourceNotFound", f"The flex-cost-allocation-policy ID '{policy_id}' does not exist")
    assert failed == [expected_failure] and not again.get("Successful"), (
        f"a second delete reported {len(again.get('Successful', []))} successes and failures "
        f"{[(f[1], f[2] == expected_failure[2]) for f in failed]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
