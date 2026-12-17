"""durable-map-past-its-failure-tolerance-fails-the-execution-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-map-past-its-failure-tolerance-fails-the-execution-rejected"
GROUP = "state-machine"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import CompletionConfig, MapConfig, StepConfig
from aws_durable_execution_sdk_python.retries import RetryStrategyConfig, create_retry_strategy

SINGLE_TRY = StepConfig(retry_strategy=create_retry_strategy(RetryStrategyConfig(max_attempts=1)))


@durable_execution
def handler(event, context: DurableContext):
    blocked = set(event["blocked"])

    def price(ctx, sku, index, skus):
        def lookup(_):
            if sku in blocked:
                raise LookupError(f"sku {sku} has no price")
            return {"sku": sku, "cents": 100 * (index + 1)}
        return ctx.step(lookup, name=f"price-{sku}", config=SINGLE_TRY)

    zero = MapConfig(completion_config=CompletionConfig(tolerated_failure_count=0))
    batch = context.map(event["skus"], price, name="price-skus", config=zero)
    batch.throw_if_error()
    return {"total": sum(r["cents"] for r in batch.get_results()), "priced": batch.success_count}
'''


def _bundle(source: str) -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.py", source)
    return raw.getvalue()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _wait_for(read, ready, *, budget_s: float, pause_s: float = 2.0):
    """Read until ``ready`` holds on the value; raise quoting the last read past the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _execution_role(ctx: Any, name: str) -> str:
    """A role Lambda assumes that may only checkpoint and read state of this check's function."""
    iam = ctx.client("iam")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = role["Arn"].split(":")[1]
    allowed = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
        "Resource": f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{name}*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="checkpoint-only",
                        PolicyDocument=json.dumps(allowed))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="checkpoint-only"),
        "NoSuchEntity"))
    return role["Arn"]


def _durable_function(ctx: Any, lam, name: str, role_arn: str) -> None:
    """Create the durable function, retrying only while its new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _bundle(_SOURCE)}, Timeout=60, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            error = exc.response["Error"]
            if (error["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in error["Message"] or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    config = _wait_for(lambda: lam.get_function_configuration(FunctionName=name),
                       lambda c: c["State"] in ("Active", "Failed"), budget_s=120.0)
    assert config["State"] == "Active", (
        f"function ended {config['State']!r}: {config.get('StateReason')!r}")


def _executions(lam, name: str) -> list[dict]:
    found, marker = [], None
    while True:
        args = {"FunctionName": name, "Qualifier": "$LATEST"}
        if marker:
            args["Marker"] = marker
        page = lam.list_durable_executions_by_function(**args)
        found.extend(page.get("DurableExecutions", []))
        marker = page.get("NextMarker")
        if not marker:
            return found


def _finish_executions(lam, name: str) -> None:
    """Stop what still runs and wait for every execution to end, so the delete finds none open."""
    try:
        open_runs = [x for x in _executions(lam, name) if x["Status"] == "RUNNING"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for run in open_runs:
        lam.stop_durable_execution(DurableExecutionArn=run["DurableExecutionArn"])
    _wait_for(lambda: _executions(lam, name),
              lambda xs: all(x["Status"] != "RUNNING" for x in xs), budget_s=60.0)


def _events(lam, arn: str) -> list[dict]:
    found, marker = [], None
    while True:
        args = {"DurableExecutionArn": arn, "IncludeExecutionData": True}
        if marker:
            args["Marker"] = marker
        page = lam.get_durable_execution_history(**args)
        found.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return found


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx: Any) -> None:
    """A durable map allowed no failed item fails its whole execution when one item fails, with
    that item's error as the execution's error and no result, while the same map over items that
    all succeed completes with their combined result.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-dmapzero-")
    role_arn = _execution_role(ctx, name)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    _durable_function(ctx, lam, name, role_arn)
    ctx.on_cleanup(lambda: _finish_executions(lam, name))
    skus = ["kettle", "toaster", "blender"]

    control = lam.invoke(
        FunctionName=name, Qualifier="$LATEST", DurableExecutionName=ctx.unique_name("ok-"),
        Payload=json.dumps({"skus": skus, "blocked": []}).encode(),
    )
    control_body = json.loads(control["Payload"].read())
    assert "FunctionError" not in control, f"the all-priced map failed: {control_body!r}"
    assert control_body == {"total": 600, "priced": 3}, f"the all-priced map returned {control_body!r}"
    control_arn = control["DurableExecutionArn"]
    control_detail = _wait_for(lambda: lam.get_durable_execution(DurableExecutionArn=control_arn),
                               lambda d: d["Status"] != "RUNNING", budget_s=120.0)
    assert control_detail["Status"] == "SUCCEEDED", (
        f"the all-priced execution ended {control_detail['Status']!r}")

    refused = lam.invoke(
        FunctionName=name, Qualifier="$LATEST", DurableExecutionName=ctx.unique_name("no-"),
        Payload=json.dumps({"skus": skus, "blocked": ["toaster"]}).encode(),
    )
    refused_body = json.loads(refused["Payload"].read())
    assert refused.get("FunctionError") == "Unhandled", (
        f"a map past its tolerance should fail the invoke, got {refused.get('FunctionError')!r}: "
        f"{refused_body!r}")
    assert refused_body == {"errorType": "CallableRuntimeError",
                            "errorMessage": "sku toaster has no price"}, (
        f"the failed invoke answered {refused_body!r}")

    arn = refused["DurableExecutionArn"]
    detail = _wait_for(lambda: lam.get_durable_execution(DurableExecutionArn=arn),
                       lambda d: d["Status"] != "RUNNING", budget_s=120.0)
    assert detail["Status"] == "FAILED", f"the execution ended {detail['Status']!r}"
    assert detail.get("Error") == {"ErrorType": "CallableRuntimeError",
                                   "ErrorMessage": "sku toaster has no price"}, (
        f"the execution recorded error {detail.get('Error')!r}")
    assert "Result" not in detail, f"a failed execution still reports a result {detail['Result']!r}"

    events = _events(lam, arn)
    item_endings = {e["Name"]: e["EventType"] for e in events if e.get("SubType") == "MapIteration"
                    and e["EventType"] in ("ContextFailed", "ContextSucceeded")}
    assert item_endings.get("map-item-1") == "ContextFailed", (
        f"the blocked item's context ended {item_endings!r}")
    step_fails = [(e["Name"], e["StepFailedDetails"]["Error"]["Payload"])
                  for e in events if e["EventType"] == "StepFailed"]
    assert step_fails == [("price-toaster", {"ErrorType": "LookupError",
                                             "ErrorMessage": "sku toaster has no price"})], (
        f"step failures in history were {step_fails!r}")
    last = events[-1]
    assert last["EventType"] == "ExecutionFailed", f"the history ended with {last['EventType']!r}"
    assert last["ExecutionFailedDetails"]["Error"]["Payload"] == detail["Error"], (
        f"the closing event recorded {last['ExecutionFailedDetails']!r}")
    # The listing catches up with an ended execution after its own read does.
    listed = _wait_for(lambda: _executions(lam, name),
                       lambda xs: len(xs) == 2 and all(x["Status"] != "RUNNING" for x in xs),
                       budget_s=60.0)
    endings = {x["DurableExecutionName"]: x["Status"] for x in listed}
    assert sorted(endings.values()) == ["FAILED", "SUCCEEDED"], (
        f"the function's executions ended {endings!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
