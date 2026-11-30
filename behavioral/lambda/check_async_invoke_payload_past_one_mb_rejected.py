"""async-invoke-payload-past-one-mb-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "async-invoke-payload-past-one-mb-rejected"
GROUP = "invoke-payload-limits"
SERVICES = ["lambda"]

# the asynchronous invocation quota, 1 MB counted as 1,048,576 bytes
_LIMIT = 1024 * 1024

# the handler records what it received as a tag on its own function, readable by ListTags
_HANDLER = """
import boto3


def handler(event, context):
    boto3.client("lambda").tag_resource(
        Resource=context.invoked_function_arn,
        Tags={"seen-" + event["mark"]: str(len(event["pad"]))},
    )
    return {"ok": True}
"""

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", source)
    return buf.getvalue()


def _frame(mark: str) -> bytes:
    return b'{"mark":"' + mark.encode() + b'","pad":""}'


def _body(total: int, mark: str) -> bytes:
    """A JSON object of exactly ``total`` bytes carrying ``mark`` and a 'q' padding string."""
    body = _frame(mark)[:-2] + b"q" * (total - len(_frame(mark))) + b'"}'
    assert len(body) == total, f"built a {len(body)}-byte body, wanted {total}"
    return body


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; returning normally fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise when the budget ends."""
    deadline = time.monotonic() + budget_s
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
            assert time.monotonic() < deadline, f"log group {name} kept reappearing"
            time.sleep(2)


def _make_function(ctx, lam, name: str, role_arn: str) -> str:
    """CreateFunction, retrying only while the new role cannot be assumed yet; returns its ARN."""
    pause = 2.0
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="main.handler", Code={"ZipFile": _zip(_HANDLER)},
                MemorySize=256, Timeout=30, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            assert attempt < 9, f"role still not assumable: {err['Message']!r}"
            time.sleep(pause)  # IAM propagation has no readable state
            pause = min(pause * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _seen(lam, arn: str) -> dict:
    return {k: v for k, v in lam.list_tags(Resource=arn)["Tags"].items() if k.startswith("seen-")}


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An Event invoke queues a payload of exactly 1 MB and the handler receives it whole, while
    one byte more is refused at the call and never reaches the handler.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-payasync-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-payasync-")
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    iam.put_role_policy(RoleName=role, PolicyName="tag-self", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:TagResource", "Resource": fn_arn}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="tag-self"), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    arn = _make_function(ctx, lam, fn, role_arn)

    got = _refusal(lambda: lam.invoke(FunctionName=fn, InvocationType="Event",
                                      Payload=_body(_LIMIT + 1, "over")))
    expected = (
        "RequestEntityTooLargeException",
        f"{_LIMIT + 1} byte payload is too large for the Event invocation type "
        f"(limit {_LIMIT} bytes)",
    )
    assert got == expected, f"a {_LIMIT + 1}-byte event was answered {got!r}, expected {expected!r}"

    queued = lam.invoke(FunctionName=fn, InvocationType="Event", Payload=_body(_LIMIT, "edge"))
    assert queued["StatusCode"] == 202, f"a 1 MB event was answered {queued['StatusCode']!r}"

    want_len = str(_LIMIT - len(_frame("edge")))
    start = time.monotonic()
    deadline = start + max(30.0, min(240.0, _time_left(ctx) - 90))
    while True:
        seen = _seen(lam, arn)
        if "seen-edge" in seen:
            break
        assert time.monotonic() < deadline, f"the 1 MB event never ran the handler; tags {seen!r}"
        time.sleep(2)
    latency = time.monotonic() - start
    assert seen["seen-edge"] == want_len, (
        f"the handler received {seen['seen-edge']!r} padding bytes, expected {want_len}"
    )

    # the refused event was sent first; hold its absence for three times the accepted one's latency
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while True:
        seen = _seen(lam, arn)
        assert "seen-over" not in seen, f"the refused event reached the handler: {seen!r}"
        if time.monotonic() >= window_end:
            break
        time.sleep(2)
    assert set(seen) == {"seen-edge"}, f"the handler recorded {sorted(seen)!r}, only seen-edge expected"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
