"""map-items-path-without-root-marker-rejected-at-create."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-items-path-without-root-marker-rejected-at-create"
GROUP = "map-definition-rejected"
SERVICES = ["lambda", "stepfunctions"]

_TAG = {"Key": "sim2real", "Value": "map-items-path-validation"}

_SOURCE = '''
def handler(event, context):
    return {"doubled": event["n"] * 2, "rid": context.aws_request_id}
'''


def _trust(service: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 4.0,
                    budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the definition to be refused, it was accepted: {result!r}")


def _machine(items_path: str, fn_arn: str) -> str:
    return json.dumps({
        "StartAt": "Each",
        "States": {"Each": {
            "Type": "Map",
            "ItemsPath": items_path,
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "INLINE"},
                "StartAt": "Double",
                "States": {"Double": {
                    "Type": "Task",
                    "Resource": "arn:aws:states:::lambda:invoke",
                    "Parameters": {"FunctionName": fn_arn, "Payload.$": "$"},
                    "ResultSelector": {"doubled.$": "$.Payload.doubled", "rid.$": "$.Payload.rid"},
                    "End": True,
                }},
            },
            "End": True,
        }},
    })


def _wait_terminal(sfn, exec_arn: str) -> dict:
    deadline = time.monotonic() + 120
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("control execution still RUNNING after 120s")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateStateMachine refuses a Map whose ItemsPath lacks the leading '$' and creates no
    machine, while the same definition with '$.values' is accepted and invokes the Lambda task
    once per array element.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    sfn = ctx.client("stepfunctions")

    fn_name = ctx.unique_name("sim2real-xsvc-ipfn-")
    exec_role = ctx.unique_name("sim2real-xsvc-ipfn-exec-")
    machine_role = ctx.unique_name("sim2real-xsvc-ipsm-exec-")

    exec_arn_role = iam.create_role(RoleName=exec_role, AssumeRolePolicyDocument=_trust(
        "lambda.amazonaws.com"), Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=exec_role), "NoSuchEntity"))
    machine_role_arn = iam.create_role(RoleName=machine_role, AssumeRolePolicyDocument=_trust(
        "states.amazonaws.com"), Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=machine_role), "NoSuchEntity"))
    target = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    iam.put_role_policy(RoleName=machine_role, PolicyName="call-double", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
                                                 "Action": "lambda:InvokeFunction",
                                                 "Resource": [target, f"{target}:*"]}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=machine_role, PolicyName="call-double"), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("double.py", _SOURCE)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = None
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=exec_arn_role,
                Handler="double.handler", Code={"ZipFile": buf.getvalue()}, Timeout=10,
                Tags={_TAG["Key"]: _TAG["Value"]})["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda refuses a role it cannot assume yet; IAM propagation settles within seconds.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    bad_name = ctx.unique_name("sim2real-xsvc-ip-bad-")
    got = _refusal(lambda: sfn.create_state_machine(
        name=bad_name, definition=_machine("values", fn_arn), roleArn=machine_role_arn,
        tags=[{"key": _TAG["Key"], "value": _TAG["Value"]}]))
    expected = ("InvalidDefinition",
                "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: Value is not a "
                "Reference Path: Reference path didn't start with '$' at /States/Each/ItemsPath'")
    assert got == expected, f"ItemsPath 'values' was refused with {got!r}, expected {expected!r}"

    pages = sfn.get_paginator("list_state_machines").paginate()
    names = {m["name"] for page in pages for m in page["stateMachines"]}
    assert bad_name not in names, "the refused definition still produced a state machine"

    good_name = ctx.unique_name("sim2real-xsvc-ip-good-")
    good_arn = sfn.create_state_machine(
        name=good_name, definition=_machine("$.values", fn_arn), roleArn=machine_role_arn,
        tags=[{"key": _TAG["Key"], "value": _TAG["Value"]}])["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=good_arn),
                             "StateMachineDoesNotExist"))
    # fixed-wait: IAM exposes no signal that the inline invoke policy is effective yet
    time.sleep(10)

    values = [{"n": 4}, {"n": 11}, {"n": 25}]
    for attempt in range(5):
        started = sfn.start_execution(stateMachineArn=good_arn, input=json.dumps(
            {"values": values}))["executionArn"]
        done = _wait_terminal(sfn, started)
        cause = done.get("cause", "")
        if attempt == 4 or not ("not authorized to perform" in cause
                                or "not authorized to assume" in cause):
            break
        time.sleep(10 * (attempt + 1))
    assert done["status"] == "SUCCEEDED", (
        f"the '$.values' control ended {done['status']!r}: error={done.get('error')!r}"
    )
    out = json.loads(done["output"])
    assert [o["doubled"] for o in out] == [8, 22, 50], f"control Map output was {out!r}"
    assert len({o["rid"] for o in out}) == 3, f"three items were not three invocations: {out!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
