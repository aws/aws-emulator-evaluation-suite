"""deploy-change-set-bucket-namespace-change-previews-replacement."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-change-set-bucket-namespace-change-previews-replacement"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_OWNER_TAG = {"Key": "sim2real", "Value": CHECK}


def _body(namespace: str, tier: str) -> str:
    """An unnamed bucket in ``namespace`` carrying a ``tier`` tag beside the owner tag."""
    props = {
        "BucketNamespace": namespace,
        "Tags": [_OWNER_TAG, {"Key": "tier", "Value": tier}],
    }
    return json.dumps({"Resources": {"Vault": {"Type": "AWS::S3::Bucket", "Properties": props}}})


def _quiet_stack(cfn, stack: str, wait_s: float = 360.0) -> dict:
    halt = time.monotonic() + wait_s
    while True:
        st = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if not st["StackStatus"].endswith("_IN_PROGRESS"):
            return st
        if time.monotonic() > halt:
            raise AssertionError(f"stack held at {st['StackStatus']!r} beyond {wait_s}s")
        time.sleep(3)


def _destroy(cfn, stack: str) -> None:
    cfn.delete_stack(StackName=stack)
    st = _quiet_stack(cfn, stack, wait_s=420.0)["StackStatus"]
    if st != "DELETE_COMPLETE":
        raise RuntimeError(f"stack {stack} delete ended {st!r}")


def _preview(cfn, stack: str, body: str, name: str) -> dict:
    """Create an UPDATE change set and return its description once it is built."""
    cs_id = cfn.create_change_set(StackName=stack, ChangeSetName=name, ChangeSetType="UPDATE",
                                  TemplateBody=body)["Id"]
    halt = time.monotonic() + 240.0
    while True:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return cs
        if time.monotonic() > halt:
            raise AssertionError(f"change set {name} held at {cs['Status']!r}")
        time.sleep(3)


def _plan(cs: dict) -> list[tuple]:
    """(action, logical id, replacement, sorted (property, recreation) pairs) per change."""
    rows = []
    for change in cs["Changes"]:
        rc = change["ResourceChange"]
        targets = sorted((d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                         for d in rc.get("Details", []) if d["Target"]["Attribute"] == "Properties")
        rows.append((rc["Action"], rc["LogicalResourceId"], rc.get("Replacement"), targets))
    return rows


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Moving a stack's bucket from the global to the account-regional namespace previews as a
    replacement that always recreates the bucket, while a tag edit previews in place; reviewing
    either leaves the live bucket and its tags untouched.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")

    stack = cfn.create_stack(StackName=ctx.unique_name("sim2real-xsvc-bns-"),
                             TemplateBody=_body("global", "cold"), Tags=[_OWNER_TAG])["StackId"]
    ctx.on_cleanup(lambda: _destroy(cfn, stack))
    created = _quiet_stack(cfn, stack)["StackStatus"]
    assert created == "CREATE_COMPLETE", f"stack ended {created!r}"
    bucket = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Vault")[
        "StackResourceDetail"]["PhysicalResourceId"]
    before = sorted((t["Key"], t["Value"]) for t in s3.get_bucket_tagging(Bucket=bucket)["TagSet"])
    assert ("tier", "cold") in before, f"deployed bucket tags {before!r} lack tier=cold"

    moved = _preview(cfn, stack, _body("account-regional", "cold"), ctx.unique_name("bns-move-"))
    assert (moved["Status"], moved["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"namespace change set is {moved['Status']!r}/{moved['ExecutionStatus']!r}"
    )
    assert _plan(moved) == [("Modify", "Vault", "True", [("BucketNamespace", "Always")])], (
        f"namespace change planned {_plan(moved)!r}"
    )

    retag = _preview(cfn, stack, _body("global", "warm"), ctx.unique_name("bns-tag-"))
    assert (retag["Status"], retag["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"tag change set is {retag['Status']!r}/{retag['ExecutionStatus']!r}"
    )
    assert _plan(retag) == [("Modify", "Vault", "False", [("Tags", "Never")])], (
        f"tag change planned {_plan(retag)!r}"
    )

    status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    assert status == "CREATE_COMPLETE", f"reviewing change sets moved the stack to {status!r}"
    still = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Vault")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert still == bucket, "the bucket's physical id changed without an execution"
    after = sorted((t["Key"], t["Value"]) for t in s3.get_bucket_tagging(Bucket=bucket)["TagSet"])
    assert after == before, f"bucket tags changed from {before!r} to {after!r} without an execution"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
