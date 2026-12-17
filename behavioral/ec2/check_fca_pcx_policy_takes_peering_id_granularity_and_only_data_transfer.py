"""fca-pcx-policy-takes-peering-id-granularity-and-only-data-transfer."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fca-pcx-policy-takes-peering-id-granularity-and-only-data-transfer"
GROUP = "flex-cost-allocation"
SERVICES = ["ec2"]

_DOC = {"ReportingGranularity": ["peering-id"], "Dimensions": ["data-transfer"]}


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


def _policies_described(ec2, description):
    """Every FCA policy whose Description is ``description``, read across all pages."""
    found, token = [], None
    while True:
        kw = {"MaxResults": 100}
        if token:
            kw["NextToken"] = token
        page = ec2.describe_networking_flex_cost_allocation_policies(**kw)
        found.extend(
            p for p in page["FlexCostAllocationPolicies"] if p.get("Description") == description
        )
        token = page.get("NextToken")
        if not token:
            return found


def _until(read, done, what, budget_s=60.0):
    """Poll ``read()`` until ``done(result)``; raises naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {budget_s}s; last read {got!r}")
        time.sleep(2)


def _delete_policy(ec2, policy_id):
    out = ec2.delete_networking_flex_cost_allocation_policies(FcaPolicyIds=[policy_id])
    failed = [f for f in out.get("Failed", []) if f.get("ResourceId") == policy_id]
    if failed and "NotFound" not in (failed[0].get("FailureCode") or ""):
        raise AssertionError(f"deleting the FCA policy failed: {failed!r}")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A pcx FCA policy accepts peering-id granularity with the data-transfer dimension and reads
    back as sent; the same policy with the data-processing dimension is refused and not created.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/networking-flex-cost-allocation-pcx.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-fca-")
    spec = [{"ResourceType": "fca-policy", "Tags": [{"Key": "sim2real", "Value": label}]}]

    created = ec2.create_networking_flex_cost_allocation_policy(
        NetworkResourceType="pcx", PcxFcaPolicyDocument=_DOC,
        Description=label, TagSpecifications=spec,
    )
    policy_id = created["FcaPolicyId"]
    ctx.on_cleanup(lambda pid=policy_id: _delete_policy(ec2, pid))
    assert re.fullmatch(r"fcap-[a-f0-9]{17}", policy_id), f"policy id has shape {policy_id!r}"

    rows = _until(
        lambda: ec2.describe_networking_flex_cost_allocation_policies(
            FcaPolicyIds=[policy_id])["FlexCostAllocationPolicies"],
        lambda r: len(r) == 1, "the pcx policy read-back",
    )
    got = rows[0]
    assert got["FcaPolicyId"] == policy_id, "the read-back answered for another policy"
    assert got["NetworkResourceType"] == "pcx", f"resource type {got.get('NetworkResourceType')!r}"
    doc = got.get("PcxFcaPolicyDocument") or {}
    assert doc.get("ReportingGranularity") == ["peering-id"], (
        f"granularity read back as {doc.get('ReportingGranularity')!r}, sent ['peering-id']"
    )
    assert doc.get("Dimensions") == ["data-transfer"], (
        f"dimensions read back as {doc.get('Dimensions')!r}, sent ['data-transfer']"
    )
    assert "NatFcaPolicyDocument" not in got, f"a pcx policy carries a NAT document: {got!r}"
    assert got.get("Description") == label, f"description read back as {got.get('Description')!r}"

    bad_label = f"{label}-dp"
    bad_spec = [{"ResourceType": "fca-policy", "Tags": [{"Key": "sim2real", "Value": bad_label}]}]
    code, msg = _refusal(lambda: ec2.create_networking_flex_cost_allocation_policy(
        NetworkResourceType="pcx",
        PcxFcaPolicyDocument={"ReportingGranularity": ["peering-id"], "Dimensions": ["data-processing"]},
        Description=bad_label, TagSpecifications=bad_spec,
    ))
    want = (
        "Value for parameter 'PcxFcaPolicyDocument' is not valid. Reason: Invalid dimension "
        "for VPC Peering: 'data-processing'. Allowed: [data-transfer]"
    )
    assert (code, msg) == ("InvalidParameterValue", want), (
        f"pcx with data-processing answered {code!r}: {msg!r}"
    )
    stray = _policies_described(ec2, bad_label)
    for p in stray:
        ctx.on_cleanup(lambda pid=p["FcaPolicyId"]: _delete_policy(ec2, pid))
    assert stray == [], f"the refused policy still created {len(stray)} policies"

    _delete_policy(ec2, policy_id)
    gone = _until(lambda: _policies_described(ec2, label), lambda r: r == [],
                  "the deleted pcx policy's absence")
    assert gone == [], f"the deleted policy still lists {len(gone)} times"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
