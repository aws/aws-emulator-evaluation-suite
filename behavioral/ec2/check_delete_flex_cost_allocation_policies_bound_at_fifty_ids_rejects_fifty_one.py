"""delete-flex-cost-allocation-policies-bound-at-fifty-ids-rejects-fifty-one."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-flex-cost-allocation-policies-bound-at-fifty-ids-rejects-fifty-one"
GROUP = "flex-cost-allocation"
SERVICES = ["ec2"]

_LIMIT = 50
# Well-formed policy ids this check never created, to fill a request up to the bound.
_UNOWNED = [f"fcap-{'0' * 12}{n:05x}" for n in range(1, _LIMIT)]


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _delete_own(ec2, policy_id):
    """Delete one own policy; only a ResourceNotFound entry for it means it is already gone."""
    out = ec2.delete_networking_flex_cost_allocation_policies(FcaPolicyIds=[policy_id])
    if policy_id in out.get("Successful", []):
        return
    codes = [f.get("FailureCode") for f in out.get("Failed", []) if f.get("ResourceId") == policy_id]
    if codes == ["ResourceNotFound"]:
        return
    raise AssertionError(f"policy {policy_id} was not deleted: {out!r}")


def _listed(ec2, policy_ids):
    """The subset of ``policy_ids`` DescribeNetworkingFlexCostAllocationPolicies still returns."""
    seen, token = set(), None
    while True:
        kw = {"Filters": [{"Name": "fca-policy-id", "Values": list(policy_ids)}]}
        if token:
            kw["NextToken"] = token
        page = ec2.describe_networking_flex_cost_allocation_policies(**kw)
        seen |= {p.get("FcaPolicyId") for p in page.get("FlexCostAllocationPolicies", [])}
        token = page.get("NextToken")
        if not token:
            return seen & set(policy_ids)


def _settled(read, want, what):
    """Poll ``read()`` until it equals ``want``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + 60
    while True:
        value = read()
        if value == want:
            return value
        assert time.monotonic() < deadline, f"{what}: still {sorted(value)} after 60 s"
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DeleteNetworkingFlexCostAllocationPolicies refuses 51 ids and deletes nothing, while 50 ids
    in one call delete the caller's own policies and list every unknown id under Failed.
    """
    ec2 = ctx.client("ec2")
    own = []
    for n in range(2):
        made = ec2.create_networking_flex_cost_allocation_policy(
            NetworkResourceType="natgw",
            NatFcaPolicyDocument={"ReportingGranularity": ["vpc"], "Dimensions": ["data-transfer"]},
            ShowBackEnabled=False,
            Description=f"sim2real {CHECK} {n}",
            TagSpecifications=[{"ResourceType": "fca-policy",
                                "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
        )
        pid = made["FcaPolicyId"]
        ctx.on_cleanup(lambda p=pid: _delete_own(ec2, p))
        assert re.fullmatch(r"fcap-[0-9a-f]{17}", pid), f"created policy id {pid!r}"
        own.append(pid)

    _settled(lambda: _listed(ec2, own), set(own), "the created policies described")

    over = own + _UNOWNED
    assert len(over) == _LIMIT + 1, len(over)
    got = _refusal(lambda: ec2.delete_networking_flex_cost_allocation_policies(FcaPolicyIds=over))
    want = (
        "InvalidParameterValue",
        f"Value (list size {len(over)} exceeds maximum of {_LIMIT}) for parameter FcaPolicyIds "
        "is invalid.",
    )
    assert got == want, f"{len(over)} policy ids gave {got!r}"
    still = _listed(ec2, own)
    assert still == set(own), f"after the refused call the own policies listed are {sorted(still)}"

    at = own + _UNOWNED[: _LIMIT - len(own)]
    assert len(at) == _LIMIT, len(at)
    out = ec2.delete_networking_flex_cost_allocation_policies(FcaPolicyIds=at)
    assert set(out.get("Successful", [])) == set(own), (
        f"Successful was {out.get('Successful')!r}, expected exactly the {len(own)} own policies"
    )
    failed = {f.get("ResourceId"): (f.get("FailureCode"), f.get("FailureReason"))
              for f in out.get("Failed", [])}
    assert set(failed) == set(at) - set(own), (
        f"Failed named {len(failed)} ids; expected the {len(at) - len(own)} unknown ones"
    )
    for pid, entry in sorted(failed.items()):
        want = ("ResourceNotFound", f"The flex-cost-allocation-policy ID '{pid}' does not exist")
        assert entry == want, f"the Failed entry for {pid} was {entry!r}, expected {want!r}"

    _settled(lambda: _listed(ec2, own), set(), "the deleted policies gone from describe")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
