"""cfn-s3-bucket-name-prefix-change-replaces-the-bucket."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-s3-bucket-name-prefix-change-replaces-the-bucket"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_MARK = {"Key": "sim2real", "Value": CHECK}


def _body(prefix: str, stage: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Vault": {"Type": "AWS::S3::Bucket", "Properties": {
            "BucketNamespace": "account-regional",
            "BucketNamePrefix": prefix,
            "Tags": [_MARK, {"Key": "stage", "Value": stage}],
        }}},
    })


def _settle(cfn, stack_id: str, goal: str, budget_s: float = 420.0) -> None:
    """Poll DescribeStacks until the stack leaves its IN_PROGRESS states; it must reach ``goal``."""
    stop = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("IN_PROGRESS"):
            assert status == goal, f"stack settled at {status!r}, expected {goal!r}"
            return
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(2)


def _change_set(cfn, stack_id: str, name: str, body: str) -> dict:
    """Create an UPDATE change set and poll it to CREATE_COMPLETE."""
    cs_id = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=name, ChangeSetType="UPDATE", TemplateBody=body
    )["Id"]
    stop = time.monotonic() + 180
    while True:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            assert cs["Status"] == "CREATE_COMPLETE", f"change set {cs['Status']!r}"
            return cs
        if time.monotonic() > stop:
            raise AssertionError(f"change set still {cs['Status']!r} after 180s")
        time.sleep(2)


def _bucket_of(cfn, stack_id: str) -> str:
    return cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Vault")[
        "StackResourceDetail"]["PhysicalResourceId"]


def _summary(cs: dict) -> list:
    """(logical id, action, replacement, [(target name, requires recreation)]) per change."""
    rows = []
    for ch in cs["Changes"]:
        rc = ch["ResourceChange"]
        rows.append((rc["LogicalResourceId"], rc["Action"], rc.get("Replacement"),
                     sorted((d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                            for d in rc.get("Details", []))))
    return rows


def _remove_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _missing(s3, bucket: str) -> str:
    """HeadBucket's error code for ``bucket``; a bucket that still answers fails the check."""
    try:
        s3.head_bucket(Bucket=bucket)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the replaced bucket still answers HeadBucket")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Changing a bucket's BucketNamePrefix is a create-only change: the change set marks it a
    replacement, a new bucket named from the new prefix takes over and the old bucket is deleted,
    while a tags-only change on the same bucket updates in place.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    first = ctx.unique_name("sim2real-xsvc-npa-")
    second = ctx.unique_name("sim2real-xsvc-npb-")
    suffix = f"-{ctx.account}-{ctx.region}-an"

    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-nprep-"), TemplateBody=_body(first, "one"),
        Tags=[_MARK],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))
    _settle(cfn, stack_id, "CREATE_COMPLETE")
    original = _bucket_of(cfn, stack_id)
    assert original == first + suffix, "the first bucket is not named from the first prefix"

    in_place = _change_set(cfn, stack_id, ctx.unique_name("sim2real-xsvc-tags-"),
                           _body(first, "two"))
    rows = _summary(in_place)
    assert rows == [("Vault", "Modify", "False", [("Tags", "Never")])], (
        f"a tags-only change must modify in place; change set rows {rows!r}"
    )
    cfn.execute_change_set(ChangeSetName=in_place["ChangeSetId"])
    _settle(cfn, stack_id, "UPDATE_COMPLETE")
    assert _bucket_of(cfn, stack_id) == original, "a tags-only update changed the physical bucket"
    stage = {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=original)["TagSet"]}
    assert stage.get("stage") == "two", f"in-place update left tags {stage!r}"

    swap = _change_set(cfn, stack_id, ctx.unique_name("sim2real-xsvc-pfx-"),
                       _body(second, "two"))
    rows = _summary(swap)
    assert rows == [("Vault", "Modify", "True", [("BucketNamePrefix", "Always")])], (
        f"a prefix change must require replacement; change set rows {rows!r}"
    )
    cfn.execute_change_set(ChangeSetName=swap["ChangeSetId"])
    _settle(cfn, stack_id, "UPDATE_COMPLETE")
    replacement = _bucket_of(cfn, stack_id)
    assert replacement == second + suffix, "the replacement is not named from the new prefix"
    s3.put_object(Bucket=replacement, Key="after.txt", Body=b"moved")
    body = s3.get_object(Bucket=replacement, Key="after.txt")["Body"].read()
    assert body == b"moved", f"replacement bucket served {body!r}"
    s3.delete_object(Bucket=replacement, Key="after.txt")
    code = _missing(s3, original)
    assert code == "404", f"HeadBucket on the replaced bucket returned {code!r}, expected '404'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
