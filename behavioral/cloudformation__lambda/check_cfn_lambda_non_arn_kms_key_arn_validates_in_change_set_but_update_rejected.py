"""cfn-lambda-non-arn-kms-key-arn-validates-in-change-set-but-update-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-non-arn-kms-key-arn-validates-in-change-set-but-update-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_WAIT_CAP_S = 300.0
_NOT_AN_ARN = "alias-without-arn-prefix"
_SOURCE = (
    "import os\n"
    "def handler(event, context):\n"
    "    return {'mode': os.environ['RUN_MODE']}\n"
)


def _template(function_name: str, kms_key_arn: str) -> str:
    """A role plus one zip function with an environment and an explicit KmsKeyArn."""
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
                    "Environment": {"Variables": {"RUN_MODE": "steady"}},
                    "KmsKeyArn": kms_key_arn,
                    "Timeout": 10,
                    "MemorySize": 128,
                },
            },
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
    """KmsKeyArn's schema pattern ends in an empty alternative, so a change set with a non-ARN value
    validates; Lambda itself refuses that value on the deployed function and leaves it unchanged.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    # positive control: the empty value deploys and the function keeps the default encryption
    fn_name = ctx.unique_name("sim2real-cfnkmsarn-")
    ok_stack = ctx.unique_name("sim2real-cfnkmsarn-ok-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    ctx.on_cleanup(lambda: _drop_stack(ctx, cfn, ok_stack))
    ok_cs = _propose(cfn, ok_stack, _template(fn_name, ""))
    status = _await_change_set(ctx, cfn, ok_cs)
    assert status["Status"] == "CREATE_COMPLETE", (
        f"the control change set ended {status['Status']!r} ({status.get('StatusReason')!r})"
    )
    rows = _validation_rows(cfn, ok_cs)
    assert rows == [], f"an empty KmsKeyArn raised validation errors: {rows!r}"
    cfn.execute_change_set(ChangeSetName=ok_cs)
    final = _await_stack(ctx, cfn, ok_stack)
    assert final == "CREATE_COMPLETE", (
        f"the control stack ended {final!r}: {_failed_events(cfn, ok_stack)!r}"
    )
    conf = lam.get_function_configuration(FunctionName=fn_name)
    assert "KMSKeyArn" not in conf, f"an empty KmsKeyArn configured a key: {conf.get('KMSKeyArn')!r}"
    out = _invoke(lam, fn_name, {})
    assert out == {"mode": "steady"}, f"the handler answered {out!r}, expected {{'mode': 'steady'}}"

    # a non-ARN value passes property validation; the change set is proposed, never executed
    bad_name = ctx.unique_name("sim2real-cfnkmsarn-prop-")
    bad_stack = ctx.unique_name("sim2real-cfnkmsarn-propstk-")
    ctx.on_cleanup(lambda: _drop_stack(ctx, cfn, bad_stack))
    bad_cs = _propose(cfn, bad_stack, _template(bad_name, _NOT_AN_ARN))
    status = _await_change_set(ctx, cfn, bad_cs)
    assert (status["Status"], status["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"a non-ARN KmsKeyArn left the change set at "
        f"{(status['Status'], status['ExecutionStatus'])!r}, expected ('CREATE_COMPLETE', 'AVAILABLE')"
    )
    rows = _validation_rows(cfn, bad_cs)
    assert rows == [], f"a non-ARN KmsKeyArn raised validation errors: {rows!r}"
    adds = sorted((c["ResourceChange"]["Action"], c["ResourceChange"]["LogicalResourceId"])
                  for c in status["Changes"])
    assert adds == [("Add", "ExecRole"), ("Add", "Worker")], f"the proposed changes were {adds!r}"
    got = _refusal(lambda: lam.get_function(FunctionName=bad_name))
    want_err = ("ResourceNotFoundException",
                f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{bad_name}")
    assert got == want_err, f"GetFunction of the unexecuted change set's function answered {got!r}"

    # Lambda refuses the same value on the deployed function and leaves it as it was
    got = _refusal(lambda: lam.update_function_configuration(
        FunctionName=fn_name, KMSKeyArn=_NOT_AN_ARN))
    want_err = ("ValidationException",
                f"1 validation error detected: Value '{_NOT_AN_ARN}' at 'kMSKeyArn' failed to "
                "satisfy constraint: Member must satisfy regular expression pattern: "
                "(arn:(aws[a-zA-Z-]*)?:[a-z0-9-.]+:.*)|()")
    assert got == want_err, f"UpdateFunctionConfiguration answered {got!r}, expected {want_err!r}"
    conf = lam.get_function_configuration(FunctionName=fn_name)
    assert "KMSKeyArn" not in conf, f"the refused update left a key: {conf.get('KMSKeyArn')!r}"
    out = _invoke(lam, fn_name, {})
    assert out == {"mode": "steady"}, f"after the refusal the handler answered {out!r}"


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


def _invoke(lam, name: str, payload: dict, qualifier: str = "$LATEST") -> dict:
    resp = lam.invoke(FunctionName=name, Qualifier=qualifier, Payload=json.dumps(payload).encode())
    body = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"the handler raised: {body!r}"
    return body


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if it is still coming back when ``budget_s`` runs out: declare it in
    cleanup.leftovers rather than pretend it converged.
    """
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
