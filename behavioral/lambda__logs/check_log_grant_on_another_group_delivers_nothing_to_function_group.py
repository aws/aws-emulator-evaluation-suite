"""log-grant-on-another-group-delivers-nothing-to-function-group."""
from __future__ import annotations

import base64
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-grant-on-another-group-delivers-nothing-to-function-group"
GROUP = "logs"
SERVICES = ["lambda", "logs"]

_CODE = """\
def handler(event, context):
    print("emit-" + event["mark"])
    return {"seen": event["mark"]}
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_ROLE_ARN = re.compile(r"^arn:([a-z-]+):iam::\d{12}:role/sim2real-lgx-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _clear_group(logs, name: str, *, reads: int = 3, budget_s: float = 90.0) -> None:
    """Delete the group and keep deleting until it stays absent for several reads."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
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
                raise AssertionError(f"{name} reappeared throughout {budget_s}s of deletes")
            time.sleep(2)


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fn.py", _CODE)
    return buf.getvalue()


def _gone(lam, name: str, budget_s: float = 60.0) -> None:
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            lam.get_function_configuration(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function {name} survived {budget_s}s after DeleteFunction")
        time.sleep(2)


def _role_writing_to(ctx, iam, group_for_arn: str, suffix: str) -> str:
    """A role whose only grant is CreateLogStream and PutLogEvents under one group's ARN."""
    name = ctx.unique_name("sim2real-lgx-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    shape = _ROLE_ARN.match(arn)
    assert shape, f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    resource = f"arn:{shape.group(1)}:logs:{ctx.region}:{ctx.account}:log-group:{group_for_arn}{suffix}"
    iam.put_role_policy(
        RoleName=name, PolicyName="log-writes",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": resource}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="log-writes"), "NoSuchEntity"
    ))
    return arn


def _new_function(ctx, lam, name: str, role_arn: str) -> None:
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="fn.handler",
                Code={"ZipFile": _archive()}, MemorySize=128, Timeout=15,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # The role is not assumable by Lambda until IAM propagates it.
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda n=name: _gone(lam, n))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _invoke(lam, fn: str, mark: str) -> None:
    resp = lam.invoke(FunctionName=fn, LogType="Tail", Payload=json.dumps({"mark": mark}).encode())
    body = json.loads(resp["Payload"].read())
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, f"{fn} failed: {body!r}"
    assert body == {"seen": mark}, f"{fn} returned {body!r}"
    tail = base64.b64decode(resp["LogResult"]).decode()
    assert f"emit-{mark}" in tail.splitlines(), f"{fn} ran without printing its line: {tail!r}"


def _matching(logs, group: str, pattern: str) -> list:
    return logs.filter_log_events(logGroupName=group, filterPattern=pattern)["events"]


def _stream_names(logs, group: str) -> list:
    return [s["logStreamName"] for s in logs.describe_log_streams(logGroupName=group)["logStreams"]]


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With CreateLogStream and PutLogEvents granted only on another log group, a function's
    output never reaches its precreated /aws/lambda/<fn> group, while a twin granted on its own
    group receives its line from the same round of invocations.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    twin_fn = ctx.unique_name("sim2real-lgx-")
    blocked_fn = ctx.unique_name("sim2real-lgx-")
    twin_group = f"/aws/lambda/{twin_fn}"
    blocked_group = f"/aws/lambda/{blocked_fn}"
    other_group = ctx.unique_name("sim2real-lgx-other-")
    for group in (twin_group, blocked_group, other_group):
        logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
        ctx.on_cleanup(lambda g=group: _clear_group(logs, g))

    twin_role = _role_writing_to(ctx, iam, twin_group, ":*:*")
    blocked_role = _role_writing_to(ctx, iam, other_group, ":*")
    _new_function(ctx, lam, twin_fn, twin_role)
    _new_function(ctx, lam, blocked_fn, blocked_role)

    # Each round invokes both functions together; the twin's arrival is the barrier.
    latency = None
    for _ in range(5):
        mark = ctx.unique_name("m")
        sent = time.monotonic()
        _invoke(lam, twin_fn, mark)
        _invoke(lam, blocked_fn, mark)
        deadline = sent + min(45.0, max(10.0, (ctx.time_left() or 300) / 8))
        while time.monotonic() < deadline:
            if _matching(logs, twin_group, f'"emit-{mark}"'):
                latency = time.monotonic() - sent
                break
            time.sleep(2)
        if latency is not None:
            break
    assert latency is not None, f"the twin's line never reached {twin_group}"

    window = max(10.0, 3.0 * latency)
    end = time.monotonic() + window
    leaked_streams: list = []
    leaked_events: list = []
    while True:
        leaked_streams = _stream_names(logs, blocked_group)
        leaked_events = _matching(logs, blocked_group, '"emit-"')
        if leaked_streams or leaked_events or time.monotonic() >= end:
            break
        time.sleep(2)
    assert leaked_streams == [], (
        f"{len(leaked_streams)} stream(s) appeared in the function's group without a grant on it"
    )
    assert leaked_events == [], (
        f"events reached the ungranted group: {[e['message'] for e in leaked_events]!r}"
    )
    assert _stream_names(logs, other_group) == [], "the other group received a stream"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
