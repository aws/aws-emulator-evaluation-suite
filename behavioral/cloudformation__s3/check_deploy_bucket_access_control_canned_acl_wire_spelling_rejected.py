"""deploy-bucket-access-control-canned-acl-wire-spelling-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'deploy-bucket-access-control-canned-acl-wire-spelling-rejected'
GROUP = 'deploy'
SERVICES = ['cloudformation', 's3']

_LOGICAL = "Ledger"


def _body(bucket: str, acl: str) -> str:
    props = {"BucketName": bucket, "AccessControl": acl}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {_LOGICAL: {"Type": "AWS::S3::Bucket", "Properties": props}},
    })


def _remove(cfn, stack_id: str) -> None:
    """Delete the stack by id and block until it reaches DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _open_change_set(ctx, cfn, bucket: str, acl: str) -> tuple[str, str]:
    """A CREATE change set for a fresh stack; the stack's removal is registered at once."""
    out = cfn.create_change_set(
        StackName=ctx.unique_name("sim2real-xsvc-acl-"),
        ChangeSetName=ctx.unique_name("sim2real-xsvc-aclcs-"),
        ChangeSetType="CREATE",
        TemplateBody=_body(bucket, acl),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda sid=out["StackId"]: _remove(cfn, sid))
    return out["StackId"], out["Id"]


def _wait_change_set(cfn, cs_id: str) -> tuple[str, str]:
    """(Status, ExecutionStatus) once the change set is CREATE_COMPLETE or FAILED."""
    deadline = time.monotonic() + 300
    while True:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return cs["Status"], cs["ExecutionStatus"]
        if time.monotonic() > deadline:
            raise AssertionError(f"change set did not settle in 300 s: {cs['Status']!r}")
        time.sleep(2)


def _validation_failures(cfn, cs_id: str) -> list:
    out = []
    for page in cfn.get_paginator("describe_events").paginate(ChangeSetName=cs_id):
        for ev in page["OperationEvents"]:
            if ev.get("ValidationStatus") == "FAILED":
                out.append((ev.get("LogicalResourceId"), ev.get("ValidationName"),
                            ev.get("ValidationFailureMode"), ev.get("ValidationPath")))
    return out


def _missing(s3, bucket: str) -> tuple:
    """The HeadBucket error for a bucket that must not exist; raise if it does."""
    try:
        s3.head_bucket(Bucket=bucket)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"bucket {bucket!r} was created although its change set was refused")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AccessControl takes CloudFormation's PascalCase names: `Private` deploys a bucket whose ACL
    holds only the owner's FULL_CONTROL, while the S3 header spelling `private` fails validation.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")

    kept = ctx.unique_name("sim2real-xsvc-aclok-")
    kept_stack, kept_cs = _open_change_set(ctx, cfn, kept, "Private")
    state = _wait_change_set(cfn, kept_cs)
    assert state == ("CREATE_COMPLETE", "AVAILABLE"), f"AccessControl Private: change set {state!r}"
    assert _validation_failures(cfn, kept_cs) == [], "Private must not fail any validation"
    cfn.execute_change_set(ChangeSetName=kept_cs)
    cfn.get_waiter("stack_create_complete").wait(
        StackName=kept_stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    acl = s3.get_bucket_acl(Bucket=kept)
    owner = acl["Owner"]["ID"]
    grants = [(g["Grantee"].get("Type"), g["Grantee"].get("ID") == owner, g["Permission"])
              for g in acl["Grants"]]
    assert grants == [("CanonicalUser", True, "FULL_CONTROL")], (
        f"a Private bucket must grant only its owner FULL_CONTROL; grants were {grants!r}"
    )

    refused = ctx.unique_name("sim2real-xsvc-aclno-")
    refused_stack, refused_cs = _open_change_set(ctx, cfn, refused, "private")
    state = _wait_change_set(cfn, refused_cs)
    assert state == ("FAILED", "UNAVAILABLE"), f"AccessControl 'private': change set {state!r}"
    got = _validation_failures(cfn, refused_cs)
    want = [(_LOGICAL, "PROPERTY_VALIDATION", "FAIL", f"/Resources/{_LOGICAL}/Properties/AccessControl")]
    assert got == want, f"failed validations: expected {want!r}, got {got!r}"
    stack = cfn.describe_stacks(StackName=refused_stack)["Stacks"][0]
    assert stack["StackStatus"] == "REVIEW_IN_PROGRESS", f"refused stack is {stack['StackStatus']!r}"
    err = _missing(s3, refused)
    assert err == ("404", "Not Found"), f"HeadBucket on the refused bucket name returned {err!r}"

    _remove(cfn, kept_stack)
    err = _missing(s3, kept)
    assert err == ("404", "Not Found"), f"HeadBucket after the stack delete returned {err!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
