"""invoke-recursion-depth-exceeded-rejected."""
from __future__ import annotations

import datetime
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-recursion-depth-exceeded-rejected"
GROUP = "recursion"
SERVICES = ["lambda"]

_DEEP = 24  # well past the documented guardrail of about 16 invocations
_SHALLOW = 5

# Each level logs one marker line, then calls itself synchronously until it reaches the stop
# level or the call is refused; the deepest level reports what ended the chain.
_SOURCE = '''
import json

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

_CLIENT = boto3.client(
    "lambda", config=Config(retries={"max_attempts": 0}, read_timeout=110, connect_timeout=10)
)


def handler(event, context):
    level, stop, run = event["level"], event["stop"], event["run"]
    print(f"descent {run} level {level}")
    if level >= stop:
        return {"deepest": level, "code": None, "message": None}
    try:
        reply = _CLIENT.invoke(
            FunctionName=context.function_name,
            Payload=json.dumps({"level": level + 1, "stop": stop, "run": run}).encode(),
        )
    except ClientError as exc:
        err = exc.response["Error"]
        return {"deepest": level, "code": err.get("Code"), "message": err.get("Message")}
    return json.loads(reply["Payload"].read())
'''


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete ``name`` until several consecutive reads find it absent; a late flush recreates it."""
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
        zf.writestr("chain.py", source)
    return buf.getvalue()


def _self_invoking_role(ctx, iam, function_arn: str) -> str:
    name = ctx.unique_name("sim2real-rdepth-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    basic = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=name, PolicyArn=basic)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=basic),
                             "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": function_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="invoke-self", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke-self"), "NoSuchEntity"))
    return arn


def _descend(lam, fn: str, stop: int, run: str) -> dict:
    reply = lam.invoke(
        FunctionName=fn, Payload=json.dumps({"level": 1, "stop": stop, "run": run}).encode()
    )
    body = reply["Payload"].read().decode()
    assert "FunctionError" not in reply, f"the outermost level raised: {body[:300]}"
    return json.loads(body)


def _levels_logged(logs, group: str, run: str) -> set:
    """Levels whose marker line for ``run`` CloudWatch Logs holds so far."""
    seen: set = set()
    kwargs = {"logGroupName": group, "filterPattern": f'"descent {run} level"'}
    while True:
        try:
            page = logs.filter_log_events(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return seen
            raise
        for ev in page["events"]:
            found = re.search(rf"descent {re.escape(run)} level (\d+)", ev["message"])
            if found:
                seen.add(int(found.group(1)))
        if not page.get("nextToken"):
            return seen
        kwargs["nextToken"] = page["nextToken"]


def _levels_when_settled(logs, group: str, run: str, want: int, budget_s: float) -> set:
    """Poll until levels 1..``want`` are logged, then keep reading for max(10 s, 3 x that latency)."""
    start = time.monotonic()
    while True:
        seen = _levels_logged(logs, group, run)
        if set(range(1, want + 1)) <= seen:
            break
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"only levels {sorted(seen)!r} of run {run!r} reached the log")
        time.sleep(2)
    # A level past ``want`` would be delivered with the same latency the logged ones showed.
    window_end = time.monotonic() + max(10.0, 3 * (time.monotonic() - start))
    while time.monotonic() < window_end:
        time.sleep(2)
        seen |= _levels_logged(logs, group, run)
    return seen


def _poll_budget(ctx, cap: float) -> float:
    """``cap`` seconds, shortened to leave room for cleanup when the runner sets a deadline."""
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 90))


def _metric_sums(cw, fn: str, since: datetime.datetime) -> dict:
    """Summed Invocations and RecursiveInvocationsDropped CloudWatch holds for ``fn`` so far."""
    end = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=1)
    sums = {}
    for metric in ("Invocations", "RecursiveInvocationsDropped"):
        points = cw.get_metric_statistics(
            Namespace="AWS/Lambda", MetricName=metric,
            Dimensions=[{"Name": "FunctionName", "Value": fn}],
            StartTime=since, EndTime=end, Period=60, Statistics=["Sum"],
        )["Datapoints"]
        sums[metric] = int(sum(p["Sum"] for p in points))
    return sums


def _metrics_when_settled(cw, fn: str, since, want: dict, budget_s: float) -> dict:
    """Poll, backing off from 2 s, until each metric reaches ``want``; keep reading for half that wait."""
    start = time.monotonic()
    pause = 2.0
    while True:
        sums = _metric_sums(cw, fn, since)
        if all(sums[k] >= v for k, v in want.items()):
            break
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"metrics reached only {sums!r} of {want!r} within {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    # Every call of one chain lands in the same minute's datapoint, so an extra one shows by then.
    window_end = time.monotonic() + max(10.0, (time.monotonic() - start) / 2)
    pause = 2.0
    while time.monotonic() < window_end:
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
        sums = _metric_sums(cw, fn, since)
    return sums


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """With the default recursion setting, a function invoking itself is refused with
    RecursiveInvocationException once the chain passes the depth limit; a short chain completes.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-recursion.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    cw = ctx.client("cloudwatch")

    fn = ctx.unique_name("sim2real-rdepth-fn-")
    created = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    function_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    role_arn = _self_invoking_role(ctx, iam, function_arn)

    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    for attempt in range(8):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="chain.handler",
                Code={"ZipFile": _package(_SOURCE)}, Timeout=120, MemorySize=512,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )

    setting = lam.get_function_recursion_config(FunctionName=fn).get("RecursiveLoop")
    assert setting == "Terminate", f"a new function's RecursiveLoop reads {setting!r}"

    short_run = ctx.unique_name("s")
    shallow = _descend(lam, fn, _SHALLOW, short_run)
    assert shallow == {"deepest": _SHALLOW, "code": None, "message": None}, (
        f"a {_SHALLOW}-level self-invocation chain must complete on its own: {shallow!r}"
    )

    deep_run = ctx.unique_name("d")
    deep = _descend(lam, fn, _DEEP, deep_run)
    refused = (deep.get("code"), deep.get("message"))
    assert refused == (
        "RecursiveInvocationException", "The invocation request exceeded maximum recursion depth."
    ), f"the {_DEEP}-level chain ended with {refused!r} at level {deep.get('deepest')!r}"
    deepest = deep["deepest"]
    # The guide states the limit as approximately 16 invocations in one chain, not an exact
    # count, so the contract graded is a refusal within two levels of 16.
    assert 14 <= deepest <= 18, (
        f"the chain was refused after level {deepest}; the documented limit is approximately 16"
    )

    seen = _levels_when_settled(logs, group, deep_run, deepest, budget_s=_poll_budget(ctx, 120))
    assert seen == set(range(1, deepest + 1)), (
        f"levels {sorted(seen)!r} ran, but only 1..{deepest} may: the refused call at level "
        f"{deepest + 1} must never reach the handler"
    )

    ran = _SHALLOW + deepest
    sums = _metrics_when_settled(
        cw, fn, created, {"Invocations": ran, "RecursiveInvocationsDropped": 1},
        budget_s=_poll_budget(ctx, 240),
    )
    assert sums == {"Invocations": ran, "RecursiveInvocationsDropped": 1}, (
        f"metrics read {sums!r}: the handler runs {_SHALLOW} + {deepest} times and exactly one "
        "recursive call is dropped, never run"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
