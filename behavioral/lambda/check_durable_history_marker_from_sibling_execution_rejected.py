"""durable-history-marker-from-sibling-execution-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-history-marker-from-sibling-execution-rejected"
GROUP = "pagination"
SERVICES = ["lambda"]

_CODE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def shout(step_context, word):
    return word.upper()


@durable_execution
def handler(event, context: DurableContext):
    out = []
    for i, word in enumerate(event["words"]):
        out.append(context.step(shout(word), name=f"shout-{i}"))
    return {"words": out}
'''

_WORDS_A = ["alpha", "bravo", "charlie", "delta"]
_WORDS_B = ["echo", "foxtrot", "golf", "hotel"]
_ENDED = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}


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


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 150.0) -> None:
    """Delete ``name`` until ``reads`` reads in a row find it gone; a late flush can recreate it."""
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
                raise AssertionError(f"log group {name} still reappearing after {budget_s}s")
            time.sleep(2)


def _bundle() -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("words.py", _CODE)
    return data.getvalue()


def _execution_role(ctx, iam, fn: str) -> str:
    """A role Lambda may assume, allowed to checkpoint its own executions and write its logs."""
    name = ctx.unique_name("sim2real-dhsib-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "lambda.amazonaws.com"}}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[a-z-]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned role ARN {arn!r} for role {name!r}")
    part = arn.split(":")[1]
    fn_arn = f"arn:{part}:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    group_arn = f"arn:{part}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
             "Resource": [fn_arn, f"{fn_arn}:*"]},
            {"Effect": "Allow", "Action": ["logs:CreateLogGroup"], "Resource": group_arn},
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"{group_arn}:*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="durable-words", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="durable-words"), "NoSuchEntity"))
    return arn


def _create_durable_function(ctx, lam, fn: str, role_arn: str) -> None:
    """Create the durable function; a just-created role is retried until Lambda can assume it."""
    wait_s = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="words.handler",
                Code={"ZipFile": _bundle()}, MemorySize=128, Timeout=30,
                DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(wait_s)  # IAM propagation exposes no state to poll
            wait_s = min(wait_s * 2, 10.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + 120
    while True:
        conf = lam.get_function_configuration(FunctionName=fn)
        if conf["State"] == "Active":
            return
        assert conf["State"] != "Failed", f"function state Failed: {conf.get('StateReason')!r}"
        assert time.monotonic() < deadline, f"function still {conf['State']!r} after 120 s"
        time.sleep(2)


def _run_to_completion(ctx, lam, fn: str, words: list[str]) -> str:
    """Start one execution of ``fn`` and return its ARN once it has SUCCEEDED."""
    name = ctx.unique_name("sim2real-dhsib-x-")
    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         Payload=json.dumps({"words": words}).encode(),
                         DurableExecutionName=name)
    arn = started.get("DurableExecutionArn")
    shape = (rf"arn:[a-z-]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:"
             rf"{re.escape(fn)}:\$LATEST/durable-execution/{re.escape(name)}/[A-Za-z0-9_-]+")
    assert arn and re.fullmatch(shape, arn), (
        f"the asynchronous invoke returned DurableExecutionArn {arn!r} for execution {name!r}")
    left = ctx.time_left()
    deadline = time.monotonic() + min(240.0, max(60.0, (600.0 if left is None else left) / 3))
    while True:
        try:
            got = lam.get_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            # a newly started execution can be briefly unreadable
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            got = {"Status": None}
        if got["Status"] in _ENDED:
            break
        assert time.monotonic() < deadline, f"execution still {got['Status']!r} at its deadline"
        time.sleep(2)
    assert got["Status"] == "SUCCEEDED", f"execution ended {got['Status']!r}: {got.get('Error')!r}"
    want = {"words": [w.upper() for w in words]}
    assert json.loads(got["Result"]) == want, f"execution result {got.get('Result')!r}, want {want!r}"
    return arn


def _event_ids(page: dict) -> list:
    return [e["EventId"] for e in page["Events"]]


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetDurableExecutionHistory refuses a NextMarker issued for another execution of the same
    function, while each execution's own NextMarker keeps returning its own next page.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_GetDurableExecutionHistory.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn = ctx.unique_name("sim2real-dhsib-fn-")
    role_arn = _execution_role(ctx, iam, fn)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_durable_function(ctx, lam, fn, role_arn)

    first = _run_to_completion(ctx, lam, fn, _WORDS_A)
    second = _run_to_completion(ctx, lam, fn, _WORDS_B)
    assert first != second, "two executions were given the same DurableExecutionArn"

    all_first = _event_ids(lam.get_durable_execution_history(DurableExecutionArn=first,
                                                             MaxItems=1000))
    all_second = _event_ids(lam.get_durable_execution_history(DurableExecutionArn=second,
                                                              MaxItems=1000))
    assert len(all_first) >= 5 and len(all_second) >= 5, (
        f"four-step executions logged {len(all_first)} and {len(all_second)} history events")

    head = lam.get_durable_execution_history(DurableExecutionArn=first, MaxItems=2)
    first_marker = head.get("NextMarker")
    assert _event_ids(head) == all_first[:2] and first_marker, (
        f"first page {_event_ids(head)!r} (want {all_first[:2]!r}), "
        f"NextMarker present={first_marker is not None}")
    own = lam.get_durable_execution_history(DurableExecutionArn=first, MaxItems=2,
                                            Marker=first_marker)
    assert _event_ids(own) == all_first[2:4], (
        f"the execution's own marker led to {_event_ids(own)!r}, want {all_first[2:4]!r}")

    other_head = lam.get_durable_execution_history(DurableExecutionArn=second, MaxItems=2)
    second_marker = other_head.get("NextMarker")
    assert second_marker, "a first page of 2 history events carried no NextMarker"

    try:
        crossed = lam.get_durable_execution_history(DurableExecutionArn=second, MaxItems=2,
                                                    Marker=first_marker)
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(
            f"a marker issued for another execution was accepted, returning events "
            f"{_event_ids(crossed)!r} of {all_second!r}")
    assert refused == ("InvalidParameterValueException", "Invalid Marker"), (
        f"a marker issued for another execution was refused with {refused!r}")

    # the refusal leaves both executions' own markers usable
    again = lam.get_durable_execution_history(DurableExecutionArn=second, MaxItems=2,
                                              Marker=second_marker)
    assert _event_ids(again) == all_second[2:4], (
        f"the second execution's own marker led to {_event_ids(again)!r}, "
        f"want {all_second[2:4]!r}")
    replay = lam.get_durable_execution_history(DurableExecutionArn=first, MaxItems=2,
                                               Marker=first_marker)
    assert _event_ids(replay) == all_first[2:4], (
        f"after the refusal the first execution's marker led to {_event_ids(replay)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
