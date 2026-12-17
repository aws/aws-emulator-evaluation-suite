"""durable-map-tolerated-failure-completes-with-item-outcomes-in-input-order."""
from __future__ import annotations

import io
import json
import time
import zipfile
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-map-tolerated-failure-completes-with-item-outcomes-in-input-order"
GROUP = "state-machine"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import CompletionConfig, MapConfig, StepConfig
from aws_durable_execution_sdk_python.retries import RetryStrategyConfig, create_retry_strategy

NO_RETRY = StepConfig(retry_strategy=create_retry_strategy(RetryStrategyConfig(max_attempts=1)))


@durable_execution
def handler(event, context: DurableContext):
    refused = set(event["refuse"])

    def shout(ctx, word, index, words):
        def work(_):
            if word in refused:
                raise ValueError(f"word {word} is refused")
            return f"{index}:{word.upper()}"
        return ctx.step(work, name=f"shout-{index}", config=NO_RETRY)

    config = MapConfig(completion_config=CompletionConfig(
        tolerated_failure_count=event["tolerate"]))
    batch = context.map(event["words"], shout, name="shout-words", config=config)
    return {
        "reason": str(getattr(batch.completion_reason, "value", batch.completion_reason)),
        "status": str(getattr(batch.status, "value", batch.status)),
        "counts": [batch.success_count, batch.failure_count, batch.total_count],
        "results": batch.get_results(),
        "items": [str(getattr(i.status, "value", i.status)) for i in batch.all],
    }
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx: Any) -> None:
    """A durable map that tolerates one failed item completes ALL_COMPLETED, returns the other
    items' results in input order, and its execution history records each item's outcome.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-dmaptol-")
    role_arn = _execution_role(ctx, name)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    _durable_function(ctx, lam, name, role_arn)
    ctx.on_cleanup(lambda: _finish_executions(lam, name))

    words = ["alpha", "beta", "gamma", "delta"]
    run_name = ctx.unique_name("tol-")
    answer = lam.invoke(
        FunctionName=name, Qualifier="$LATEST", DurableExecutionName=run_name,
        Payload=json.dumps({"words": words, "refuse": ["gamma"], "tolerate": 1}).encode(),
    )
    body = json.loads(answer["Payload"].read())
    assert answer["StatusCode"] == 200 and "FunctionError" not in answer, (
        f"the tolerated map should return normally, got {answer.get('FunctionError')!r}: {body!r}")
    assert body["reason"] == "ALL_COMPLETED", f"completion reason was {body['reason']!r}"
    assert body["status"] == "FAILED", f"a batch with one failed item reported {body['status']!r}"
    assert body["counts"] == [3, 1, 4], f"succeeded/failed/total were {body['counts']!r}"
    assert body["results"] == ["0:ALPHA", "1:BETA", "3:DELTA"], (
        f"the surviving results should keep input order, got {body['results']!r}")
    assert body["items"] == ["SUCCEEDED", "SUCCEEDED", "FAILED", "SUCCEEDED"], (
        f"per-item statuses were {body['items']!r}")

    arn = answer["DurableExecutionArn"]
    detail = _wait_for(lambda: lam.get_durable_execution(DurableExecutionArn=arn),
                       lambda d: d["Status"] != "RUNNING", budget_s=120.0)
    assert detail["Status"] == "SUCCEEDED", (
        f"the execution ended {detail['Status']!r}: {detail.get('Error')!r}")
    assert json.loads(detail["Result"]) == body, (
        f"the recorded result {detail.get('Result')!r} differs from the invoke's {body!r}")

    events = _events(lam, arn)
    contexts = {}
    for e in events:
        if e.get("SubType") in ("Map", "MapIteration"):
            contexts.setdefault((e["SubType"], e["Name"]), []).append(e["EventType"])
    expected = {("Map", "shout-words"): ["ContextStarted", "ContextSucceeded"]}
    for index in range(len(words)):
        ending = "ContextFailed" if words[index] == "gamma" else "ContextSucceeded"
        expected[("MapIteration", f"map-item-{index}")] = ["ContextStarted", ending]
    assert contexts == expected, f"map contexts in history were {contexts!r}, expected {expected!r}"

    failed = [e for e in events if e["EventType"] == "ContextFailed"]
    payload = failed[0]["ContextFailedDetails"]["Error"]["Payload"]
    assert payload == {"ErrorType": "CallableRuntimeError", "ErrorMessage": "word gamma is refused"}, (
        f"the failed item's context recorded {payload!r}")
    step_fails = [e for e in events if e["EventType"] == "StepFailed"]
    assert [(e["Name"], e["StepFailedDetails"]["Error"]["Payload"]) for e in step_fails] == [
        ("shout-2", {"ErrorType": "ValueError", "ErrorMessage": "word gamma is refused"})
    ], f"step failures in history were {step_fails!r}"
    assert events[-1]["EventType"] == "ExecutionSucceeded", (
        f"the history ended with {events[-1]['EventType']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
