"""deploy-lambda-code-sourcekmskeyarn-applied-but-absent-from-drift-read."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-code-sourcekmskeyarn-applied-but-absent-from-drift-read"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_CODE = "def handler(event, context):\n    return {'sealed': event.get('n', 0) * 3}\n"


def _template(fn_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"PackageKey": {"Type": "String"}},
        "Resources": {
            "InvokeRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Principal": {"Service": "lambda.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }],
                    },
                },
            },
            "Sealed": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "MemorySize": 256,
                    "Role": {"Fn::GetAtt": ["InvokeRole", "Arn"]},
                    "Code": {"ZipFile": _CODE, "SourceKMSKeyArn": {"Ref": "PackageKey"}},
                },
            },
        },
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure except ``not_found`` codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, reads: int = 2, interval_s: float = 3.0,
                    budget_s: float = 30.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _stack_settled(cf, stack: str, want: str, budget_s: float = 600.0) -> None:
    """Poll with growing pauses until the stack stops progressing; it must end in ``want``."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        try:
            status = cf.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if want != "DELETE_COMPLETE" or exc.response["Error"]["Code"] != "ValidationError":
                raise
            return
        if not status.endswith("_IN_PROGRESS"):
            assert status == want, f"stack {stack!r} reached {status!r}, expected {want!r}"
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack!r} still {status!r} after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _delete_stack_and_wait(cf, stack: str) -> None:
    cf.delete_stack(StackName=stack)
    _stack_settled(cf, stack, "DELETE_COMPLETE")


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion at the 7-day minimum; already scheduled counts as done."""
    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    if state != "PendingDeletion":
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _not_found(ctx, read) -> tuple[str, str]:
    """(code, message with the account masked) of the refused read; a success raises."""
    try:
        result = read()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "").replace(ctx.account, "<account>")
    raise AssertionError(f"the read was expected to be refused but returned {result!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Code.SourceKMSKeyArn is applied to the deployed package, which Lambda reports and still runs,
    yet CloudFormation's own read of the function carries no SourceKMSKeyArn, so drift stays IN_SYNC.
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    kms = ctx.client("kms")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-xsvc-pkgkey-fn-")
    stack = ctx.unique_name("sim2real-xsvc-pkgkey-")

    # Lambda seals and opens the package itself, so the key policy names the Lambda service.
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdmin", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "LambdaPackage", "Effect": "Allow",
             "Principal": {"Service": "lambda.amazonaws.com"},
             "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*"},
        ],
    }
    key_arn = kms.create_key(
        Description=f"sim2real-{CHECK}", Policy=json.dumps(policy),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    # Registered first so it runs last, after the function using the key is gone.
    ctx.on_cleanup(_teardown(lambda: _retire_key(kms, key_arn), "NotFoundException"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    cf.create_stack(
        StackName=stack, TemplateBody=_template(fn_name),
        Parameters=[{"ParameterKey": "PackageKey", "ParameterValue": key_arn}],
        Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_stack_and_wait(cf, stack)))
    _stack_settled(cf, stack, "CREATE_COMPLETE")

    code = lam.get_function(FunctionName=fn_name)["Code"]
    assert code.get("SourceKMSKeyArn") == key_arn, (
        "Lambda must report the template's customer managed key as the package key, "
        f"got {'a different key' if code.get('SourceKMSKeyArn') else 'none'}"
    )
    resp = lam.invoke(FunctionName=fn_name, Payload=json.dumps({"n": 14}).encode())
    body = resp["Payload"].read().decode()
    assert "FunctionError" not in resp, f"the key-sealed package failed to run: {body!r}"
    assert json.loads(body) == {"sealed": 42}, f"the handler computed {body!r}, expected 42"

    drift = cf.detect_stack_resource_drift(
        StackName=stack, LogicalResourceId="Sealed"
    )["StackResourceDrift"]
    actual = json.loads(drift["ActualProperties"])
    expected = json.loads(drift["ExpectedProperties"])
    assert (actual.get("FunctionName"), actual.get("MemorySize")) == (fn_name, 256), (
        f"the drift read must reflect the live function, got MemorySize {actual.get('MemorySize')!r}"
    )
    assert "SourceKMSKeyArn" not in json.dumps(actual), (
        f"a write-only SourceKMSKeyArn must not be returned when the function is read: {actual.get('Code')!r}"
    )
    assert "SourceKMSKeyArn" not in json.dumps(expected), (
        f"the compared template properties must omit the write-only key: {expected.get('Code')!r}"
    )
    assert drift["StackResourceDriftStatus"] == "IN_SYNC", (
        f"an untouched function must be IN_SYNC, got {drift['StackResourceDriftStatus']!r}: "
        f"{drift.get('PropertyDifferences')!r}"
    )

    _delete_stack_and_wait(cf, stack)
    gone = _not_found(ctx, lambda: lam.get_function(FunctionName=fn_name))
    want = f"Function not found: arn:aws:lambda:{ctx.region}:<account>:function:{fn_name}"
    assert gone == ("ResourceNotFoundException", want), (
        f"after the stack delete the function read gave {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
