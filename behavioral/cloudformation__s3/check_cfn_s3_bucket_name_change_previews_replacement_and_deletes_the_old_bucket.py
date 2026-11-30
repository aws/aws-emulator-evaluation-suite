"""cfn-s3-bucket-name-change-previews-replacement-and-deletes-the-old-bucket."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-s3-bucket-name-change-previews-replacement-and-deletes-the-old-bucket"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]


def _body(bucket: str, owner: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Data": {
                "Type": "AWS::S3::Bucket",
                "Properties": {"BucketName": bucket,
                               "Tags": [{"Key": "owner", "Value": owner}]},
            },
        },
    })


def _stack_status(cfn, stack_id: str, budget_s: float = 420.0) -> str:
    limit = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > limit:
            raise AssertionError(f"stack stuck at {status!r} after {budget_s}s")
        time.sleep(2)


def _preview(cfn, ctx, stack_id: str, body: str) -> dict:
    """An UPDATE change set for ``body``, once CloudFormation has computed it."""
    arn = cfn.create_change_set(StackName=stack_id, TemplateBody=body, ChangeSetType="UPDATE",
                                ChangeSetName=ctx.unique_name("sim2real-xsvc-rename-cs-"))["Id"]
    limit = time.monotonic() + 240.0
    while True:
        desc = cfn.describe_change_set(ChangeSetName=arn)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return desc
        if time.monotonic() > limit:
            raise AssertionError(f"change set stuck at {desc['Status']!r}")
        time.sleep(2)


def _plan(desc: dict) -> list[tuple]:
    """(logical id, action, replacement, scope) of each planned resource change."""
    return [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
             c["ResourceChange"].get("Replacement"), sorted(c["ResourceChange"].get("Scope", [])))
            for c in desc["Changes"]]


def _stack_gone(cfn, stack_id: str):
    def undo() -> None:
        cfn.delete_stack(StackName=stack_id)
        cfn.get_waiter("stack_delete_complete").wait(
            StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    return undo


def _object_gone(s3, bucket: str, key: str):
    def undo() -> None:
        try:
            s3.delete_object(Bucket=bucket, Key=key)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    return undo


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"call was expected to fail but returned {out!r}")


def _owner_tag(s3, bucket: str) -> str:
    tagset = s3.get_bucket_tagging(Bucket=bucket)["TagSet"]
    return {t["Key"]: t["Value"] for t in tagset}.get("owner", "<absent>")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """BucketName is create-only: a change set renaming the bucket previews a replacement where a
    tag edit previews none, and executing it moves the stack to a new bucket that serves objects
    while the old bucket is deleted.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    first = ctx.unique_name("sim2real-xsvc-rename-a-")
    second = ctx.unique_name("sim2real-xsvc-rename-b-")

    stack_id = cfn.create_stack(StackName=ctx.unique_name("sim2real-xsvc-rename-"),
                                TemplateBody=_body(first, "jane"), Tags=_LABEL)["StackId"]
    ctx.on_cleanup(_stack_gone(cfn, stack_id))
    status = _stack_status(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"initial stack ended {status!r}"
    assert _owner_tag(s3, first) == "jane", f"first bucket tag is {_owner_tag(s3, first)!r}"

    retag = _preview(cfn, ctx, stack_id, _body(first, "john"))
    assert retag["Status"] == "CREATE_COMPLETE", f"tag change set is {retag['Status']!r}"
    assert _plan(retag) == [("Data", "Modify", "False", ["Properties"])], (
        f"a tag edit should modify in place, plans {_plan(retag)!r}")
    retag_details = [(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                     for d in retag["Changes"][0]["ResourceChange"]["Details"]]
    assert retag_details == [("Tags", "Never")], f"tag change details are {retag_details!r}"

    rename = _preview(cfn, ctx, stack_id, _body(second, "jane"))
    assert rename["Status"] == "CREATE_COMPLETE", f"rename change set is {rename['Status']!r}"
    assert _plan(rename) == [("Data", "Modify", "True", ["Properties"])], (
        f"a rename should replace the bucket, plans {_plan(rename)!r}")
    details = [(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
               for d in rename["Changes"][0]["ResourceChange"]["Details"]]
    assert details == [("BucketName", "Always")], f"rename change details are {details!r}"

    cfn.delete_change_set(ChangeSetName=retag["ChangeSetId"])
    cfn.execute_change_set(ChangeSetName=rename["ChangeSetId"])
    status = _stack_status(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"rename update ended {status!r}"

    physical = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Data")["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == second, "the stack's bucket after the rename is not the new name"
    assert _owner_tag(s3, second) == "jane", f"new bucket tag is {_owner_tag(s3, second)!r}"
    gone = _refusal(lambda: s3.head_bucket(Bucket=first))
    assert gone == ("404", "Not Found"), f"the replaced bucket still answers: {gone!r}"
    put_old = _refusal(lambda: s3.put_object(Bucket=first, Key="late.txt", Body=b"x"))
    assert put_old == ("NoSuchBucket", "The specified bucket does not exist"), (
        f"writing to the replaced bucket gave {put_old!r}")

    body = f"lives in {second}".encode()
    s3.put_object(Bucket=second, Key="moved.txt", Body=body)
    ctx.on_cleanup(_object_gone(s3, second, "moved.txt"))
    read = s3.get_object(Bucket=second, Key="moved.txt")["Body"].read()
    assert read == body, f"the replacement bucket served {read!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
