"""cfn-function-application-log-level-outside-enum-rejected."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-function-application-log-level-outside-enum-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_SOURCE = (
    "import logging\n"
    "log = logging.getLogger()\n"
    "def handler(event, context):\n"
    "    log.info('quiet-' + event['mark'])\n"
    "    log.warning('loud-' + event['mark'])\n"
    "    return {'mark': event['mark']}\n"
)
_WAIT_CAP_S = 300.0


def _stack_body(function_name: str, app_level: str) -> str:
    """Role and a JSON-logging function whose application log level is ``app_level``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                       "Principal": {"Service": "lambda.amazonaws.com"}}],
                    },
                    "ManagedPolicyArns": [
                        "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
                    ],
                    "Tags": _TAG,
                },
            },
            "Handler": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": function_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": _SOURCE},
                    "MemorySize": 128,
                    "Timeout": 15,
                    "LoggingConfig": {"LogFormat": "JSON", "ApplicationLogLevel": app_level,
                                      "SystemLogLevel": "WARN"},
                    "Tags": _TAG,
                },
            },
        },
    })


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _settled(ctx, cfn, stack_id: str) -> dict:
    """The stack once no operation is in progress on it."""
    left = ctx.time_left()
    cap = _WAIT_CAP_S if left is None else max(1.0, min(_WAIT_CAP_S, left - 5.0))
    deadline = time.monotonic() + cap
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {cap:.0f}s")
        time.sleep(3)


def _resource_events(cfn, stack_id: str) -> list[tuple]:
    rows = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        rows.extend((e["LogicalResourceId"], e["ResourceStatus"]) for e in page["StackEvents"])
    return rows


def _validation_rows(cfn, stack_id: str) -> set[tuple]:
    """``(logical id, name, status, failure mode, path)`` of each failed validation event."""
    rows, token = set(), None
    while True:
        kw = {"StackName": stack_id, **({"NextToken": token} if token else {})}
        page = cfn.describe_events(**kw)
        for e in page.get("OperationEvents", []):
            if e.get("ValidationStatus") == "FAILED":
                rows.add((e.get("LogicalResourceId"), e.get("ValidationName"),
                          e.get("ValidationStatus"), e.get("ValidationFailureMode"),
                          e.get("ValidationPath")))
        token = page.get("NextToken")
        if not token:
            return rows


def _drop_stack(ctx, cfn, stack_id: str) -> None:
    try:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if "does not exist" in exc.response["Error"].get("Message", ""):
            return
        raise
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS"):
        _settled(ctx, cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    final = _settled(ctx, cfn, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _purge_log_group(logs, name: str, budget_s: float = 150.0) -> None:
    """Delete ``name`` until three reads in a row find it gone; a late log flush can recreate it."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = [g for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
                 if g["logGroupName"] == name]
        if found:
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(5)


def _tail_records(out) -> list[dict]:
    """The JSON log records in an invoke's ``LogType=Tail`` result."""
    text = base64.b64decode(out["LogResult"]).decode("utf-8")
    records = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            records.append(json.loads(line))
    return records


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """AWS::Lambda::Function refuses an ApplicationLogLevel outside TRACE..FATAL before provisioning;
    the same stack at WARN deploys, and its invocations emit WARN application records, not INFO.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-lambda-function-loggingconfig.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    ok_fn = ctx.unique_name("sim2real-xsvc-lvlok-")
    ok_stack = ctx.unique_name("sim2real-xsvc-lvlok-stk-")
    ctx.on_cleanup(lambda: _purge_log_group(logs, f"/aws/lambda/{ok_fn}"))
    ok_id = cfn.create_stack(StackName=ok_stack, TemplateBody=_stack_body(ok_fn, "WARN"),
                             Capabilities=["CAPABILITY_IAM"], Tags=_TAG)["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(ctx, cfn, ok_id))
    status = _settled(ctx, cfn, ok_id)["StackStatus"]
    assert status == "CREATE_COMPLETE", f"the WARN stack ended {status!r}"

    conf = lam.get_function_configuration(FunctionName=ok_fn)["LoggingConfig"]
    assert (conf.get("LogFormat"), conf.get("ApplicationLogLevel")) == ("JSON", "WARN"), (
        f"the deployed function reports LoggingConfig {conf!r}"
    )

    mark = ctx.unique_name("m")
    out = lam.invoke(FunctionName=ok_fn, LogType="Tail",
                     Payload=json.dumps({"mark": mark}).encode())
    body = json.loads(out["Payload"].read())
    assert out.get("FunctionError") is None and body == {"mark": mark}, (
        f"the WARN function answered FunctionError={out.get('FunctionError')!r} body={body!r}"
    )
    app = sorted(
        (r.get("level"), r.get("message"))
        for r in _tail_records(out)
        if isinstance(r.get("message"), str) and r["message"].endswith(mark)
    )
    # The Python runtime names the level as its logging module does.
    assert app == [("WARNING", f"loud-{mark}")], (
        f"at ApplicationLogLevel WARN the invocation's application records were {app!r}"
    )

    # The one broken thing: a level name the enum does not list.
    bad_fn = ctx.unique_name("sim2real-xsvc-lvlbad-")
    bad_stack = ctx.unique_name("sim2real-xsvc-lvlbad-stk-")
    ctx.on_cleanup(lambda: _purge_log_group(logs, f"/aws/lambda/{bad_fn}"))
    bad_id = cfn.create_stack(StackName=bad_stack, TemplateBody=_stack_body(bad_fn, "VERBOSE"),
                              Capabilities=["CAPABILITY_IAM"], Tags=_TAG)["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(ctx, cfn, bad_id))
    status = _settled(ctx, cfn, bad_id)["StackStatus"]
    assert status == "ROLLBACK_COMPLETE", f"the VERBOSE stack ended {status!r}"

    rows = _validation_rows(cfn, bad_id)
    want = {("Handler", "PROPERTY_VALIDATION", "FAILED", "FAIL",
             "/Resources/Handler/Properties/LoggingConfig/ApplicationLogLevel")}
    assert rows == want, f"failed validations were {sorted(rows)!r}, expected {sorted(want)!r}"

    touched = sorted({lid for lid, _ in _resource_events(cfn, bad_id) if lid != bad_stack})
    assert touched == [], f"validation must stop before provisioning, yet events name {touched!r}"

    got = _refusal(lambda: lam.get_function(FunctionName=bad_fn))
    arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{bad_fn}"
    assert got == ("ResourceNotFoundException", f"Function not found: {arn}"), (
        f"the refused stack's function must not exist; GetFunction answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
