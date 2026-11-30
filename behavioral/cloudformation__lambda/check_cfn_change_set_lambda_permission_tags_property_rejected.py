"""cfn-change-set-lambda-permission-tags-property-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-change-set-lambda-permission-tags-property-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_WAIT_CAP_S = 300.0
_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"


def _template(function_name: str, account: str, bucket_arn: str, grant_tags) -> str:
    """A role, a zip function and one permission; ``grant_tags`` adds Tags to the permission."""
    grant = {
        "FunctionName": {"Ref": "Worker"},
        "Action": "lambda:InvokeFunction",
        "Principal": "s3.amazonaws.com",
        "SourceAccount": account,
        "SourceArn": bucket_arn,
    }
    if grant_tags is not None:
        grant["Tags"] = grant_tags
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": {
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
            "Worker": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": function_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": _SOURCE},
                    "Timeout": 10,
                    "MemorySize": 128,
                },
            },
            "Grant": {"Type": "AWS::Lambda::Permission", "Properties": grant},
        },
    })


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:deploy",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """AWS::Lambda::Permission is not taggable: a Tags property on it fails property validation,
    while the same permission in a stack carrying stack-level tags deploys into the policy.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    bucket_arn = f"arn:aws:s3:::{ctx.unique_name('sim2real-cfnpermtag-src-')}"

    # positive control: no Tags on the permission; the stack's own tags do not block it
    fn_name = ctx.unique_name("sim2real-cfnpermtag-")
    ok_stack = ctx.unique_name("sim2real-cfnpermtag-ok-")
    ctx.on_cleanup(lambda: _drop_stack(ctx, cfn, ok_stack))
    ok_cs = _propose(cfn, ok_stack, _template(fn_name, ctx.account, bucket_arn, None))
    status = _await_change_set(ctx, cfn, ok_cs)
    assert status["Status"] == "CREATE_COMPLETE", (
        f"the control change set ended {status['Status']!r} ({status.get('StatusReason')!r})"
    )
    rows = _validation_rows(cfn, ok_cs)
    assert rows == [], f"the untagged permission raised validation errors: {rows!r}"
    cfn.execute_change_set(ChangeSetName=ok_cs)
    final = _await_stack(ctx, cfn, ok_stack)
    assert final == "CREATE_COMPLETE", (
        f"the control stack ended {final!r}: {_failed_events(cfn, ok_stack)!r}"
    )
    policy = json.loads(lam.get_policy(FunctionName=fn_name)["Policy"])
    granted = [(s["Action"], s["Principal"], s["Condition"]["ArnLike"]["AWS:SourceArn"])
               for s in policy["Statement"]]
    want = [("lambda:InvokeFunction", {"Service": "s3.amazonaws.com"}, bucket_arn)]
    assert granted == want, f"the function policy holds {granted!r}, expected {want!r}"
    fn_tags = lam.list_tags(Resource=lam.get_function(FunctionName=fn_name)["Configuration"]["FunctionArn"])["Tags"]
    assert fn_tags.get("sim2real") == CHECK, (
        f"the taggable function did not receive the stack tag: {fn_tags!r}"
    )

    # break one thing: a Tags list on the permission
    bad_name = ctx.unique_name("sim2real-cfnpermtag-bad-")
    bad_stack = ctx.unique_name("sim2real-cfnpermtag-badstk-")
    ctx.on_cleanup(lambda: _drop_stack(ctx, cfn, bad_stack))
    body = _template(bad_name, ctx.account, bucket_arn, [{"Key": "sim2real", "Value": CHECK}])
    bad_cs = _propose(cfn, bad_stack, body)
    status = _await_change_set(ctx, cfn, bad_cs)
    assert (status["Status"], status["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"a tagged permission left the change set at "
        f"{(status['Status'], status['ExecutionStatus'])!r}, expected ('FAILED', 'UNAVAILABLE')"
    )
    rows = _validation_rows(cfn, bad_cs)
    want_rows = [("Grant", "PROPERTY_VALIDATION", "FAILED", "FAIL",
                  "/Resources/Grant/Properties/Tags")]
    assert rows == want_rows, f"validation rows were {rows!r}, expected {want_rows!r}"

    # the effect is absent: the refused change set cannot run and created no function
    got = _refusal(lambda: cfn.execute_change_set(ChangeSetName=bad_cs))
    want_err = ("InvalidChangeSetStatus",
                f"ChangeSet [{bad_cs}] cannot be executed in its current status of [FAILED]")
    assert got == want_err, f"ExecuteChangeSet answered {got!r}, expected {want_err!r}"
    got = _refusal(lambda: lam.get_function(FunctionName=bad_name))
    want_err = ("ResourceNotFoundException",
                f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{bad_name}")
    assert got == want_err, f"GetFunction of the refused stack's function answered {got!r}"


def _failed_events(cfn, stack: str) -> list:
    """(logical id, status, reason) of every *_FAILED stack event, for failure messages."""
    out = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack):
        out.extend((e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
                   for e in page["StackEvents"] if e["ResourceStatus"].endswith("_FAILED"))
    return out


def _propose(cfn, stack: str, body: str) -> str:
    """CreateChangeSet of type CREATE for a new stack; returns the change set id."""
    return cfn.create_change_set(
        StackName=stack, ChangeSetName="propose", ChangeSetType="CREATE", TemplateBody=body,
        Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Id"]


def _deadline(ctx) -> float:
    left = ctx.time_left()
    cap = _WAIT_CAP_S if left is None else max(5.0, min(_WAIT_CAP_S, left - 10.0))
    return time.monotonic() + cap


def _await_change_set(ctx, cfn, cs_id: str) -> dict:
    """Poll DescribeChangeSet until change set creation reaches a terminal status."""
    end = _deadline(ctx)
    while True:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return cs
        if time.monotonic() > end:
            raise AssertionError(f"change set still {cs['Status']!r} at the deadline")
        time.sleep(3)


def _await_stack(ctx, cfn, stack: str) -> str:
    """Poll DescribeStacks until the stack leaves every *_IN_PROGRESS status."""
    end = _deadline(ctx)
    while True:
        st = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if not st.endswith("_IN_PROGRESS"):
            return st
        if time.monotonic() > end:
            raise AssertionError(f"stack {stack} still {st!r} at the deadline")
        time.sleep(4)


def _validation_rows(cfn, cs_id: str) -> list:
    """(logical id, ValidationName, status, failure mode, path) per VALIDATION_ERROR event."""
    rows = []
    token = None
    while True:
        kw = {"ChangeSetName": cs_id}
        if token:
            kw["NextToken"] = token
        page = cfn.describe_events(**kw)
        rows.extend(
            (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
             e.get("ValidationFailureMode"), e.get("ValidationPath"))
            for e in page.get("OperationEvents", []) if e.get("EventType") == "VALIDATION_ERROR"
        )
        token = page.get("NextToken")
        if not token:
            return sorted(rows)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_stack(ctx, cfn, stack: str) -> None:
    """Delete ``stack`` and wait for DELETE_COMPLETE; a stack that never existed is done."""
    try:
        st = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Message"] == f"Stack with id {stack} does not exist":
            return
        raise
    if st == "DELETE_COMPLETE":
        return
    if st.endswith("_IN_PROGRESS") and st != "REVIEW_IN_PROGRESS":
        _await_stack(ctx, cfn, stack)
    cfn.delete_stack(StackName=stack)
    try:
        st = _await_stack(ctx, cfn, stack)
    except ClientError as exc:
        if exc.response["Error"]["Message"] == f"Stack with id {stack} does not exist":
            return
        raise
    if st != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack} delete ended {st!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
