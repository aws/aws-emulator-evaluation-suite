"""map-item-processor-invokes-lambda-once-per-item-of-items-path."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-item-processor-invokes-lambda-once-per-item-of-items-path"
GROUP = "map-fan-out"
SERVICES = ["lambda", "stepfunctions"]

_TAG = {"Key": "sim2real", "Value": "map-item-processor-fan-out"}

_HANDLER = '''
def handler(event, context):
    return {"got": event, "request_id": context.aws_request_id}
'''

_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

_STATES_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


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


def _zipped(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _new_role(ctx, iam, name: str, trust: dict) -> str:
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the function, retrying while Lambda cannot yet assume a just-created role."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zipped(_HANDLER)}, Timeout=10, MemorySize=128,
                Tags={_TAG["Key"]: _TAG["Value"]},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _finish(sfn, sm_arn: str, payload: dict) -> dict:
    """Run one execution to a terminal status, starting again only while the role trust settles."""
    for attempt in range(5):
        exec_arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload))[
            "executionArn"]
        deadline = time.monotonic() + 120
        while True:
            desc = sfn.describe_execution(executionArn=exec_arn)
            if desc["status"] != "RUNNING":
                break
            if time.monotonic() > deadline:
                raise AssertionError("execution still RUNNING after 120s")
            time.sleep(2)
        cause = desc.get("cause", "")
        settling = "not authorized to assume" in cause or "not authorized to perform" in cause
        if not settling or attempt == 4:
            return desc
        time.sleep(10 * (attempt + 1))
    raise AssertionError("unreachable")


def _events(sfn, exec_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [e for page in pages for e in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An inline Map's ItemProcessor invokes its Lambda task once per element of the array that
    ItemsPath selects, as separate invocations whose results keep the input order; an empty
    array at that path succeeds with no invocation at all.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    sfn = ctx.client("stepfunctions")

    fn_name = ctx.unique_name("sim2real-xsvc-mapfn-")
    fn_role = ctx.unique_name("sim2real-xsvc-mapfn-role-")
    sm_role = ctx.unique_name("sim2real-xsvc-mapsm-role-")
    fn_role_arn = _new_role(ctx, iam, fn_role, _LAMBDA_TRUST)
    sm_role_arn = _new_role(ctx, iam, sm_role, _STATES_TRUST)
    own_fn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "lambda:InvokeFunction",
        "Resource": [own_fn, f"{own_fn}:*"]}]}
    iam.put_role_policy(RoleName=sm_role, PolicyName="invoke-own-function",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=sm_role, PolicyName="invoke-own-function"), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _create_function(lam, fn_name, fn_role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    definition = {
        "StartAt": "PerOrder",
        "States": {"PerOrder": {
            "Type": "Map",
            "ItemsPath": "$.batch.orders",
            "ItemSelector": {"order.$": "$$.Map.Item.Value", "position.$": "$$.Map.Item.Index"},
            "MaxConcurrency": 2,
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "INLINE"},
                "StartAt": "Price",
                "States": {"Price": {
                    "Type": "Task",
                    "Resource": "arn:aws:states:::lambda:invoke",
                    "Parameters": {"FunctionName": fn_arn, "Payload.$": "$"},
                    "OutputPath": "$.Payload",
                    "End": True,
                }},
            },
            "End": True,
        }},
    }
    sm_name = ctx.unique_name("sim2real-xsvc-map-")
    sm_arn = sfn.create_state_machine(
        name=sm_name, definition=json.dumps(definition), roleArn=sm_role_arn,
        type="STANDARD", tags=[{"key": _TAG["Key"], "value": _TAG["Value"]}],
    )["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=sm_arn),
                             "StateMachineDoesNotExist"))
    # fixed-wait: IAM exposes no signal that the inline invoke policy is effective yet
    time.sleep(10)

    orders = [{"sku": f"sku-{n}", "qty": n * 3} for n in range(1, 6)]
    decoy = list(range(9))
    run_a = _finish(sfn, sm_arn, {"orders": decoy, "batch": {"orders": orders}})
    assert run_a["status"] == "SUCCEEDED", (
        f"the five-item execution ended {run_a['status']!r}: "
        f"error={run_a.get('error')!r} cause={run_a.get('cause')!r}"
    )
    results = json.loads(run_a["output"])
    assert isinstance(results, list) and len(results) == len(orders), (
        f"Map output should hold one result per ItemsPath element ({len(orders)}), got {results!r}"
    )
    got = [r["got"] for r in results]
    expected = [{"order": o, "position": i} for i, o in enumerate(orders)]
    assert got == expected, f"Map results out of input order or altered: {got!r}"
    request_ids = {r["request_id"] for r in results}
    assert len(request_ids) == len(orders), (
        f"{len(orders)} items should be {len(orders)} distinct invocations, "
        f"got {len(request_ids)} distinct request ids"
    )

    history = _events(sfn, run_a["executionArn"])
    scheduled = [e for e in history if e["type"] == "TaskScheduled"]
    assert len(scheduled) == len(orders), (
        f"history shows {len(scheduled)} TaskScheduled events, expected {len(orders)}"
    )
    kinds = {(e["taskScheduledEventDetails"]["resourceType"],
              e["taskScheduledEventDetails"]["resource"]) for e in scheduled}
    assert kinds == {("lambda", "invoke")}, f"scheduled task resources were {kinds!r}"
    started = [e for e in history if e["type"] == "MapStateStarted"]
    assert [e["mapStateStartedEventDetails"]["length"] for e in started] == [len(orders)], (
        f"MapStateStarted lengths {[e.get('mapStateStartedEventDetails') for e in started]!r}"
    )

    run_b = _finish(sfn, sm_arn, {"orders": decoy, "batch": {"orders": []}})
    assert run_b["status"] == "SUCCEEDED", (
        f"the empty-array execution ended {run_b['status']!r}: error={run_b.get('error')!r}"
    )
    assert json.loads(run_b["output"]) == [], f"empty ItemsPath output was {run_b['output']!r}"
    empty_history = _events(sfn, run_b["executionArn"])
    empty_scheduled = [e for e in empty_history if e["type"] == "TaskScheduled"]
    assert empty_scheduled == [], (
        f"an empty ItemsPath array scheduled {len(empty_scheduled)} task(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
