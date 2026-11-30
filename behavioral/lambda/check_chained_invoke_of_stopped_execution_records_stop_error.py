"""chained-invoke-of-stopped-execution-records-stop-error."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "chained-invoke-of-stopped-execution-records-stop-error"
GROUP = "state-machine"
SERVICES = ["lambda"]

_FULFILMENT_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _hand_off(callback_id, step_context):
    return None


@durable_execution
def handler(event, context: DurableContext):
    context.wait_for_callback(
        _hand_off,
        name="warehouse-pick",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(240)),
    )
    return {"picked": True}
'''

_ORDER_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution


@durable_execution
def handler(event, context: DurableContext):
    try:
        context.invoke(event["fulfilment"], {"orderId": "ord-9120"}, name="run-fulfilment")
    except Exception:
        return {"fulfilment": "did-not-complete"}
    return {"fulfilment": "completed"}
'''

_HALT = {"ErrorType": "WarehouseClosed", "ErrorMessage": "the warehouse halted picking for the day"}

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_DURABLE_POLICY = "AWSLambdaBasicDurableExecutionRolePolicy"


def _durable_policy_document(ctx) -> str:
    """The statements of the AWS-managed AWSLambdaBasicDurableExecutionRolePolicy policy, as an inline policy."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup",
                    "logs:CreateLogStream",
                    "logs:PutLogEvents",
                    "lambda:CheckpointDurableExecution",
                    "lambda:GetDurableExecutionState"
                ],
                "Resource": "*"
            }
        ]
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 8, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("workflow.py", source)
    return buf.getvalue()


def _wait_for(read, done, what: str, budget_s: float = 150.0):
    """Re-read until ``done(value)`` holds; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _make_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-chstop-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_DURABLE_POLICY,
                        PolicyDocument=_durable_policy_document(ctx))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=_DURABLE_POLICY), "NoSuchEntity"))
    return arn


def _make_durable_function(ctx, lam, logs, role_arn: str, source: str, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="workflow.handler", Code={"ZipFile": _package(source)},
                Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 600, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by Lambda; nothing reports when it is.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _wait_for(lambda: lam.get_function_configuration(FunctionName=name)["State"],
              lambda s: s in ("Active", "Failed"), "function Active")
    state = lam.get_function_configuration(FunctionName=name)["State"]
    assert state == "Active", f"durable function settled at {state!r}, expected 'Active'"
    return name


def _events(lam, arn: str, include_data: bool) -> list:
    """Every history event of ``arn``, following NextMarker; empty while the record propagates."""
    found: list = []
    marker = None
    while True:
        kwargs = {"DurableExecutionArn": arn, "IncludeExecutionData": include_data,
                  "MaxItems": 100}
        if marker:
            kwargs["Marker"] = marker
        try:
            page = lam.get_durable_execution_history(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException" and not found:
                return []
            raise
        found.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return found


def _grant_invoke(ctx, iam, role_arn: str, target_arn: str) -> None:
    """Let the execution role invoke ``target_arn`` and its qualified versions."""
    role_name = role_arn.rsplit("/", 1)[1]
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "lambda:InvokeFunction",
        "Resource": [target_arn, f"{target_arn}:*"],
    }]}
    iam.put_role_policy(RoleName=role_name, PolicyName="invoke-fulfilment",
                        PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="invoke-fulfilment"),
        "NoSuchEntity"))


def _execution_arn_shape(ctx, fn: str, run_name: str) -> re.Pattern:
    """The ARN shape of a durable execution of ``fn`` at $LATEST named ``run_name``."""
    return re.compile(
        rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{re.escape(ctx.account)}:function:"
        rf"{re.escape(fn)}:\$LATEST/durable-execution/{run_name}/[A-Za-z0-9_-]+"
    )


def _start_order(ctx, lam, parent: str, target: str):
    """Start the caller until its chained invoke starts; returns (execution ARN, started event).

    A fresh invoke grant is not yet effective while IAM propagates it; nothing reports when it
    is, so an execution whose chained invoke was denied is replaced, a bounded number of times.
    """
    for attempt in range(6):
        run_name = ctx.unique_name("order-")
        started = lam.invoke(FunctionName=parent, Qualifier="$LATEST", InvocationType="Event",
                             Payload=json.dumps({"fulfilment": target}).encode(),
                             DurableExecutionName=run_name)
        assert started["StatusCode"] == 202, (
            f"async durable invoke answered {started['StatusCode']!r}"
        )
        arn = started.get("DurableExecutionArn")
        ctx.on_cleanup(_teardown(lambda a=arn: lam.stop_durable_execution(DurableExecutionArn=a),
                                 "ResourceNotFoundException"))
        shape = _execution_arn_shape(ctx, parent, re.escape(run_name))
        assert isinstance(arn, str) and shape.fullmatch(arn), (
            f"the caller's DurableExecutionArn is not its $LATEST durable-execution ARN named "
            f"{run_name!r} (got a {type(arn).__name__} of {len(arn or '')} characters)"
        )
        # The started event names the chained execution once Lambda has started it.
        events = _wait_for(
            lambda a=arn: _events(lam, a, True),
            lambda evs: any(
                (e["EventType"] == "ChainedInvokeStarted"
                 and e["ChainedInvokeStartedDetails"].get("DurableExecutionArn"))
                or e["EventType"] == "ChainedInvokeFailed" for e in evs),
            "the chained invoke starting or failing")
        failed = [e for e in events if e["EventType"] == "ChainedInvokeFailed"]
        if not failed:
            return arn, next(e for e in events if e["EventType"] == "ChainedInvokeStarted")
        kind = failed[0]["ChainedInvokeFailedDetails"]["Error"].get("Payload", {}).get("ErrorType")
        if kind != "AccessDeniedException" or attempt == 5:
            raise AssertionError(f"the chained invoke failed with {kind!r} before it was stopped")
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the chained invoke never started")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Stopping the durable execution a chained invoke started records ChainedInvokeStopped in the
    caller's history carrying the stop error, and the caller's invoke raises instead of returning.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-invoking.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_GetDurableExecutionHistory.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _make_role(ctx, iam)
    child = _make_durable_function(ctx, lam, logs, role_arn, _FULFILMENT_SOURCE,
                                   "sim2real-chstop-child-")
    child_arn = lam.get_function_configuration(FunctionName=child)["FunctionArn"]
    _grant_invoke(ctx, iam, role_arn, child_arn)
    parent = _make_durable_function(ctx, lam, logs, role_arn, _ORDER_SOURCE,
                                    "sim2real-chstop-parent-")

    target = f"{child_arn}:$LATEST"
    parent_exec, chained = _start_order(ctx, lam, parent, target)
    assert chained["ChainedInvokeStartedDetails"].get("FunctionName") == target, (
        f"ChainedInvokeStarted targets {chained['ChainedInvokeStartedDetails'].get('FunctionName')!r}"
    )
    child_exec = chained["ChainedInvokeStartedDetails"]["DurableExecutionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.stop_durable_execution(DurableExecutionArn=child_exec),
                             "ResourceNotFoundException"))
    child_shape = _execution_arn_shape(ctx, child, "[A-Za-z0-9_-]+")
    assert isinstance(child_exec, str) and child_shape.fullmatch(child_exec), (
        f"the chained DurableExecutionArn is not an execution of the target at $LATEST "
        f"(got a {type(child_exec).__name__} of {len(child_exec or '')} characters)"
    )
    op_id, op_name = chained.get("Id"), chained.get("Name")
    assert isinstance(op_id, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", op_id), (
        f"ChainedInvokeStarted carries no 1-64 character operation Id "
        f"(got a {type(op_id).__name__} of {len(op_id or '')} characters)"
    )
    assert op_name == "run-fulfilment", (
        f"ChainedInvokeStarted is named {op_name!r}, expected the invoke's name 'run-fulfilment'"
    )

    _wait_for(lambda: _events(lam, child_exec, False),
              lambda evs: any(e["EventType"] == "CallbackStarted" for e in evs),
              "the chained execution's CallbackStarted event")
    lam.stop_durable_execution(DurableExecutionArn=child_exec, Error=_HALT)

    child_final = _wait_for(lambda: lam.get_durable_execution(DurableExecutionArn=child_exec),
                            lambda e: e["Status"] != "RUNNING", "the chained execution's end")
    assert child_final["Status"] == "STOPPED", f"chained execution reports {child_final['Status']!r}"

    final = _wait_for(lambda: lam.get_durable_execution(DurableExecutionArn=parent_exec),
                      lambda e: e["Status"] != "RUNNING", "the caller's terminal status")
    assert final["Status"] == "SUCCEEDED", f"caller settled at {final['Status']!r}"
    assert json.loads(final["Result"]) == {"fulfilment": "did-not-complete"}, (
        f"the stopped chained invoke should raise in the caller, Result was {final['Result']!r}"
    )

    history = _events(lam, parent_exec, True)
    stops = [e for e in history if e["EventType"] == "ChainedInvokeStopped"]
    assert len(stops) == 1, f"caller history holds {len(stops)} ChainedInvokeStopped events"
    assert (stops[0].get("Id"), stops[0].get("Name")) == (op_id, op_name), (
        f"ChainedInvokeStopped is operation {stops[0].get('Name')!r}, "
        f"expected the started one {op_name!r} under the same Id"
    )
    error = stops[0]["ChainedInvokeStoppedDetails"]["Error"]
    assert error.get("Payload") == _HALT, (
        f"ChainedInvokeStoppedDetails.Error.Payload is {error.get('Payload')!r}, expected {_HALT!r}"
    )
    assert error.get("Truncated") is False, f"full payload reported Truncated={error.get('Truncated')!r}"
    other = [e["EventType"] for e in history
             if e["EventType"] in ("ChainedInvokeSucceeded", "ChainedInvokeFailed",
                                   "ChainedInvokeTimedOut")]
    assert other == [], f"a stopped chained invoke also recorded {other!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
