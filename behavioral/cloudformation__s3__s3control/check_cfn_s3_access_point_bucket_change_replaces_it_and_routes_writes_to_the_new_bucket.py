"""cfn-s3-access-point-bucket-change-replaces-it-and-routes-writes-to-the-new-bucket."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-s3-access-point-bucket-change-replaces-it-and-routes-writes-to-the-new-bucket"
GROUP = "cloudformation"
SERVICES = ["cloudformation", "s3", "s3control"]


def _template(target: str, first: str, second: str) -> str:
    """Two buckets and one unnamed access point on ``target`` (logical id of either bucket)."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Left": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": first}},
            "Right": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": second}},
            "Gate": {"Type": "AWS::S3::AccessPoint", "Properties": {"Bucket": {"Ref": target}}},
        },
    })


def _settle(cf, stack_id: str, goal: str, budget_s: float = 600.0) -> None:
    """Poll the stack until it leaves every *_IN_PROGRESS status; fail unless it is ``goal``."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            assert status == goal, f"stack reached {status!r}, expected {goal!r}"
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(3)


def _change_set_ready(cf, cs_id: str, budget_s: float = 300.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        cs = cf.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after {budget_s}s")
        time.sleep(3)


def _remove_stack(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    _settle(cf, stack_id, "DELETE_COMPLETE")


def _drain(s3, bucket: str) -> None:
    """Remove every object version in ``bucket``; a bucket already gone needs nothing."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                left = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
                if left:
                    raise RuntimeError(f"{len(left)} object(s) survived DeleteObjects: {left[:2]!r}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _gate_id(cf, stack_id: str) -> str:
    return cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Gate"
    )["StackResourceDetail"]["PhysicalResourceId"]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation",
      "concern:data-plane", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Bucket is create-only on AWS::S3::AccessPoint: a change set marks the edit as an always
    recreation, executing it mints a new access point on the new bucket, and the old one is gone.
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")
    stack = ctx.unique_name("sim2real-xsvc-aprep")
    first = ctx.unique_name("sim2real-xsvc-aprep-l")
    second = ctx.unique_name("sim2real-xsvc-aprep-r")

    stack_id = cf.create_stack(
        StackName=stack, TemplateBody=_template("Left", first, second),
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cf, sid))
    ctx.on_cleanup(lambda b=first: _drain(s3, b))
    ctx.on_cleanup(lambda b=second: _drain(s3, b))
    _settle(cf, stack_id, "CREATE_COMPLETE")

    old = _gate_id(cf, stack_id)
    assert s3c.get_access_point(AccountId=ctx.account, Name=old)["Bucket"] == first, (
        "the access point does not front the first bucket after create"
    )

    cs_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-move"),
        TemplateBody=_template("Right", first, second), ChangeSetType="UPDATE",
    )["Id"]
    changes = _change_set_ready(cf, cs_id)["Changes"]
    rows = [c["ResourceChange"] for c in changes]
    gate = [r for r in rows if r["LogicalResourceId"] == "Gate"]
    assert [r["LogicalResourceId"] for r in rows] == ["Gate"], f"change set touches {rows!r}"
    assert (gate[0]["Action"], gate[0]["Replacement"]) == ("Modify", "True"), (
        f"Bucket edit planned as {gate[0]['Action']!r}/{gate[0]['Replacement']!r}"
    )
    targets = [(d["Target"]["Name"], d["Target"]["RequiresRecreation"])
               for d in gate[0]["Details"] if d["Target"]["Attribute"] == "Properties"]
    assert ("Bucket", "Always") in targets, f"property details were {targets!r}"

    cf.execute_change_set(ChangeSetName=cs_id)
    _settle(cf, stack_id, "UPDATE_COMPLETE")

    new = _gate_id(cf, stack_id)
    assert new != old, "the stack kept the same access point across a create-only change"
    seen = s3c.get_access_point(AccountId=ctx.account, Name=new)
    assert seen["Bucket"] == second, f"replacement fronts {seen['Bucket']!r}, expected the second"
    gone = _refusal(lambda: s3c.get_access_point(AccountId=ctx.account, Name=old))
    assert gone == ("NoSuchAccessPoint", "The specified accesspoint does not exist"), (
        f"the replaced access point answered {gone!r}"
    )

    payload = b"routed by the replacement"
    s3.put_object(Bucket=seen["AccessPointArn"], Key="moved.bin", Body=payload)
    landed = s3.get_object(Bucket=second, Key="moved.bin")["Body"].read()
    assert landed == payload, f"second bucket holds {landed!r}"
    missing = _refusal(lambda: s3.head_object(Bucket=first, Key="moved.bin"))
    assert missing == ("404", "Not Found"), f"first bucket head answered {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
