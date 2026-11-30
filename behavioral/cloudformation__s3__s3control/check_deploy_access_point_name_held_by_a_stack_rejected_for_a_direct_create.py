"""deploy-access-point-name-held-by-a-stack-rejected-for-a-direct-create."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-access-point-name-held-by-a-stack-rejected-for-a-direct-create"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3", "s3control"]


def _stack_body(bucket: str, point: str) -> str:
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Held": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": bucket}},
                "HeldPoint": {
                    "Type": "AWS::S3::AccessPoint",
                    "Properties": {"Bucket": {"Ref": "Held"}, "Name": point},
                },
            },
        }
    )


def _guarded(undo, *gone_codes: str):
    """A cleanup that treats only the resource's own not-found codes as already deleted."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _stack_gone(cfn, stack_id: str) -> None:
    """Delete the stack and block until DELETE_COMPLETE; the waiter raises otherwise."""
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 200}
    )


def _settled_stack(cfn, stack_id: str, budget_s: float = 420.0) -> str:
    """Poll until the stack has no operation in progress; return the status."""
    stop = time.monotonic() + budget_s
    status = None
    while time.monotonic() < stop:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        time.sleep(4)
    raise AssertionError(f"stack still in progress after {budget_s}s: {status!r}")


def _refused(fn) -> tuple:
    """(code, message) of the ClientError fn raises; a success fails the check."""
    try:
        res = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {res!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An access point name a stack's AWS::S3::AccessPoint holds cannot be taken by a direct create
    for another bucket; another name can, and the held name is free once the stack is deleted.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")
    acct = ctx.account

    spare = ctx.unique_name("sim2real-xsvc-aphold-spare-")
    s3.create_bucket(Bucket=spare, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_guarded(lambda b=spare: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=spare, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    held_bucket = ctx.unique_name("sim2real-xsvc-aphold-")
    point = ctx.unique_name("sim2real-xsvc-aphold-")
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-aphold-"),
        TemplateBody=_stack_body(held_bucket, point),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _stack_gone(cfn, sid))
    status = _settled_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack should create, got {status!r}"
    fronted = s3c.get_access_point(AccountId=acct, Name=point)["Bucket"]
    assert fronted == held_bucket, f"stack access point fronts {fronted!r}, expected {held_bucket!r}"

    # Control: a fresh name binds to the spare bucket directly.
    other = ctx.unique_name("sim2real-xsvc-aphold-")
    s3c.create_access_point(AccountId=acct, Name=other, Bucket=spare)
    ctx.on_cleanup(
        _guarded(lambda n=other: s3c.delete_access_point(AccountId=acct, Name=n), "NoSuchAccessPoint")
    )
    got = s3c.get_access_point(AccountId=acct, Name=other)["Bucket"]
    assert got == spare, f"control access point fronts {got!r}, expected {spare!r}"

    # Refusal: the stack's name, for the spare bucket.
    err = _refused(lambda: s3c.create_access_point(AccountId=acct, Name=point, Bucket=spare))
    want = (
        "AccessPointAlreadyOwnedByYou",
        "Your previous request to create the named accesspoint succeeded and you already own it.",
    )
    assert err == want, f"reusing a held name: expected {want!r}, got {err!r}"
    still = s3c.get_access_point(AccountId=acct, Name=point)["Bucket"]
    assert still == held_bucket, f"the held access point moved to {still!r}; it must still front {held_bucket!r}"

    # Restore: deleting the stack frees the name, and the identical create then succeeds.
    _stack_gone(cfn, stack_id)
    freed = _refused(lambda: s3c.get_access_point(AccountId=acct, Name=point))
    assert freed == ("NoSuchAccessPoint", "The specified accesspoint does not exist"), (
        f"the stack delete should remove its access point; get_access_point gave {freed!r}"
    )
    s3c.create_access_point(AccountId=acct, Name=point, Bucket=spare)
    ctx.on_cleanup(
        _guarded(lambda n=point: s3c.delete_access_point(AccountId=acct, Name=n), "NoSuchAccessPoint")
    )
    now = s3c.get_access_point(AccountId=acct, Name=point)["Bucket"]
    assert now == spare, f"the freed name should now front {spare!r}, got {now!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
