"""deploy-lambda-function-name-change-replaces-the-function."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-function-name-change-replaces-the-function"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_CODE = (
    "def handler(event, context):\n"
    "    return {'name': context.function_name, 'echo': event.get('probe')}\n"
)
# The terminal states of an update; CREATE_COMPLETE is not one, so a poll that starts before
# the update begins keeps waiting.
_UPDATE_TERMINAL = ("UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE",
                    "UPDATE_ROLLBACK_FAILED")


def _template(fn_name: str) -> str:
    """An execution role with no policies and one inline-code function named ``fn_name``."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "RunnerRole": {"Type": "AWS::IAM::Role",
                           "Properties": {"AssumeRolePolicyDocument": trust}},
            "Runner": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                "Timeout": 10, "Role": {"Fn::GetAtt": ["RunnerRole", "Arn"]},
                "Code": {"ZipFile": _CODE}}},
        },
    })


def _stack_state(cfn, stack_id: str) -> str:
    try:
        return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError" and "does not exist" in str(exc):
            return "GONE"
        raise


def _until(read, done, what: str, limit_s: float = 600, every_s: float = 5):
    """Poll ``read()`` until ``done`` holds for it; raise naming the last value otherwise."""
    end = time.monotonic() + limit_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what}: still {value!r} after {limit_s}s")
        time.sleep(every_s)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack once it is idle; raise unless the delete completes."""
    state = _until(lambda: _stack_state(cfn, stack_id), lambda s: not s.endswith("_IN_PROGRESS"),
                   "stack idle before delete")
    if state in ("GONE", "DELETE_COMPLETE"):
        return
    cfn.delete_stack(StackName=stack_id)
    state = _until(lambda: _stack_state(cfn, stack_id), lambda s: not s.endswith("_IN_PROGRESS"),
                   "stack delete")
    if state not in ("GONE", "DELETE_COMPLETE"):
        raise AssertionError(f"stack delete ended {state!r}")


def _clear_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until three reads in a row find it absent."""
    end = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > end:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(4)


def _error_of(call):
    """(code, message) of the ClientError ``call`` raises; an unexpected success raises."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got {out!r}")


def _invoke(lam, name: str, probe: str) -> dict:
    resp = lam.invoke(FunctionName=name, Payload=json.dumps({"probe": probe}).encode())
    assert resp["StatusCode"] == 200, f"invoke status {resp['StatusCode']!r}"
    assert "FunctionError" not in resp, f"invoke reported {resp.get('FunctionError')!r}"
    return json.loads(resp["Payload"].read())


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """FunctionName is create-only: a change set renaming the function plans a replacement, and
    executing it leaves only the new function, which serves invocations, while the old is gone."""
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    first = ctx.unique_name("sim2real-xsvc-fnrn-a-")
    second = ctx.unique_name("sim2real-xsvc-fnrn-b-")
    stack = ctx.unique_name("sim2real-xsvc-fnrn-")

    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{second}"))
    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{first}"))
    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_template(first), Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid))
    state = _until(lambda: _stack_state(cfn, stack_id), lambda s: not s.endswith("_IN_PROGRESS"),
                   "stack create")
    assert state == "CREATE_COMPLETE", f"stack create ended {state!r}"
    before = _invoke(lam, first, "before")
    assert before == {"name": first, "echo": "before"}, f"first function answered {before!r}"
    first_arn = lam.get_function(FunctionName=first)["Configuration"]["FunctionArn"]

    cs_name = ctx.unique_name("sim2real-rename-")
    cs_id = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=cs_name, ChangeSetType="UPDATE",
        TemplateBody=_template(second), Capabilities=["CAPABILITY_IAM"],
    )["Id"]
    cs = _until(lambda: cfn.describe_change_set(ChangeSetName=cs_id),
                lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"), "change set")
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    changes = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"] for c in cs["Changes"]}
    assert sorted(changes) == ["Runner"], f"change set touches {sorted(changes)!r}, expected Runner"
    plan = changes["Runner"]
    assert (plan["Action"], plan["Replacement"]) == ("Modify", "True"), (
        f"Runner planned as {plan['Action']!r} with Replacement {plan['Replacement']!r}")
    targets = [(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
               for d in plan["Details"] if d["Target"].get("Attribute") == "Properties"]
    assert targets == [("FunctionName", "Always")], f"property change details {targets!r}"

    cfn.execute_change_set(ChangeSetName=cs_id)
    state = _until(lambda: _stack_state(cfn, stack_id),
                   lambda s: s in _UPDATE_TERMINAL, "stack update")
    assert state == "UPDATE_COMPLETE", f"stack update ended {state!r}"

    runner = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Runner")["StackResourceDetail"]
    assert runner["PhysicalResourceId"] == second, (
        f"Runner's physical id after the rename is {runner['PhysicalResourceId']!r}, "
        "expected the new function name")
    after = _invoke(lam, second, "after")
    assert after == {"name": second, "echo": "after"}, f"renamed function answered {after!r}"
    gone = _error_of(lambda: lam.get_function(FunctionName=first))
    assert gone == ("ResourceNotFoundException", f"Function not found: {first_arn}"), (
        f"the replaced function still answers: {gone!r}")
    stale = _error_of(lambda: lam.invoke(FunctionName=first, Payload=b"{}"))
    assert stale == ("ResourceNotFoundException", f"Function not found: {first_arn}:$LATEST"), (
        f"invoking the replaced function gave {stale!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
