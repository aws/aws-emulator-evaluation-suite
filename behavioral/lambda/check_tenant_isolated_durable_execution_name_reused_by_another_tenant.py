"""tenant-isolated-durable-execution-name-reused-by-another-tenant."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tenant-isolated-durable-execution-name-reused-by-another-tenant"
GROUP = "tenant-isolation"
SERVICES = ["lambda"]

_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_FINISHED = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")

# One checkpointed step whose result is derived from the event.
_HANDLER = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def tally(step_context, seats):
    return {"booked": len(seats), "first": min(seats)}


@durable_execution
def handler(event, context: DurableContext):
    return context.step(tally(event["seats"]), name="tally")
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; a late flush recreates it."""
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
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("courier.py", source)
    return buf.getvalue()


def _cap(ctx, wanted_s: float, reserve_s: float) -> float:
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - reserve_s))


def _until(read, done, *, budget_s: float, what: str, interval_s: float = 2.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(interval_s)


def _make_role(ctx, iam, name: str) -> str:
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC),
                             "NoSuchEntity"))
    checkpoints = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
        "Resource": f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{name}*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="checkpoints",
                        PolicyDocument=json.dumps(checkpoints))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="checkpoints"),
                             "NoSuchEntity"))
    return arn


def _create_function(lam, fn: str, role_arn: str) -> None:
    """Create the PER_TENANT durable function, retrying while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn,
                Handler="courier.handler", Code={"ZipFile": _zip(_HANDLER)},
                Timeout=30, MemorySize=128,
                TenancyConfig={"TenantIsolationMode": "PER_TENANT"},
                DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or \
                    "cannot be assumed" not in msg or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _executions(lam, fn: str) -> list:
    found, marker = [], None
    while True:
        kwargs = {"FunctionName": fn, "Qualifier": "$LATEST"}
        if marker:
            kwargs["Marker"] = marker
        page = lam.list_durable_executions_by_function(**kwargs)
        found.extend(page.get("DurableExecutions", []))
        marker = page.get("NextMarker")
        if not marker:
            return found


def _history(lam, arn: str) -> list:
    events, marker = [], None
    while True:
        kwargs = {"DurableExecutionArn": arn}
        if marker:
            kwargs["Marker"] = marker
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return events


def _stop_unfinished(lam, fn: str) -> None:
    """Stop any execution still running, then wait until every one has finished."""
    try:
        runs = _executions(lam, fn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for run_ in runs:
        if run_["Status"] not in _FINISHED:
            try:
                lam.stop_durable_execution(DurableExecutionArn=run_["DurableExecutionArn"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
    _until(lambda: _executions(lam, fn),
           lambda xs: all(x["Status"] in _FINISHED for x in xs),
           budget_s=120.0, what="every durable execution finished")


def _delete_function(lam, fn: str) -> None:
    """Delete the function and wait until GetFunction no longer finds it."""
    try:
        lam.delete_function(FunctionName=fn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

    def gone() -> bool:
        try:
            lam.get_function(FunctionName=fn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _until(gone, bool, budget_s=180.0, what=f"function {fn} deleted", interval_s=3.0)


def _execution(lam, arn: str):
    """The execution, or None while a just-queued one is not yet readable."""
    try:
        return lam.get_durable_execution(DurableExecutionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


@tags("axis:happy-path", "cap:c3", "concern:data-plane",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a PER_TENANT durable function an execution name is not scoped to its tenant: an async invoke
    from another tenant naming a finished execution, with its payload or another, returns that
    execution and starts no second run.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-tdn-")
    role_arn = _make_role(ctx, iam, fn)

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(lambda: _delete_function(lam, fn))
    ctx.on_cleanup(lambda: _stop_unfinished(lam, fn))
    _until(lambda: lam.get_function_configuration(FunctionName=fn)["State"],
           lambda s: s in ("Active", "Failed"), budget_s=_cap(ctx, 120.0, 200.0),
           what="function Active")

    payload = json.dumps({"seats": [14, 3, 9]}).encode()
    name = ctx.unique_name("booking-")

    def start(tenant: str, body: bytes):
        return lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                          DurableExecutionName=name, TenantId=tenant, Payload=body)

    began = time.monotonic()
    first = start("hall-north", payload)
    assert first["StatusCode"] == 202, f"first tenant's invoke answered {first['StatusCode']!r}"
    arn = first.get("DurableExecutionArn", "")
    assert f":function:{fn}:$LATEST/durable-execution/{name}/" in arn, (
        f"durable execution ARN has an unexpected form: {arn!r}")
    final = _until(lambda: _execution(lam, arn),
                   lambda e: e is not None and e["Status"] in _FINISHED,
                   budget_s=_cap(ctx, 150.0, 200.0), what="first execution finished")
    latency = time.monotonic() - began
    assert final["Status"] == "SUCCEEDED", f"first execution ended {final['Status']!r}"
    assert json.loads(final["Result"]) == {"booked": 3, "first": 3}, f"result {final['Result']!r}"

    answers = {}
    for label, body in (("same payload", payload), ("other payload", json.dumps({"seats": [21]}).encode())):
        got = start("hall-south", body)
        answers[label] = (got["StatusCode"], got.get("DurableExecutionArn") == arn)
    assert answers == {"same payload": (202, True), "other payload": (202, True)}, (
        f"another tenant's invokes under the name answered (status, same ARN): {answers!r}")

    # The listing shows the first run before the absence of any other run is read from it.
    _until(lambda: {x["DurableExecutionArn"] for x in _executions(lam, fn)},
           lambda arns: arn in arns, budget_s=_cap(ctx, 60.0, 200.0),
           what="first execution listed under the function")

    # Hold the absence of a second run over a window sized from the first run's latency.
    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    extra, steps = set(), set()
    while True:
        listed = {x["DurableExecutionArn"] for x in _executions(lam, fn)}
        assert arn in listed, f"the first execution dropped out of the listing: {sorted(listed)!r}"
        extra |= listed - {arn}
        kinds = [e["EventType"] for e in _history(lam, arn)]
        steps.add(kinds.count("StepStarted"))
        if time.monotonic() >= deadline:
            break
        time.sleep(2.0)
    assert extra == set(), f"{len(extra)} other execution(s) started under the function"
    assert steps == {1}, f"the execution's step started {sorted(steps)!r} times across the window"
    assert kinds[-1] == "ExecutionSucceeded" and kinds.count("ExecutionStarted") == 1, (
        f"the execution should have started once and succeeded, history was {kinds!r}")
    again = lam.get_durable_execution(DurableExecutionArn=arn)
    assert (again["Status"], json.loads(again["Result"])) == ("SUCCEEDED", {"booked": 3, "first": 3}), (
        f"the first tenant's execution changed: {again['Status']!r} {again.get('Result')!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
