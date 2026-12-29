"""invoke-malformed-request-id-header-rejected-before-the-handler-runs."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-malformed-request-id-header-rejected-before-the-handler-runs"
GROUP = "invoke-request-headers"
SERVICES = ["lambda"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_SOURCE = (
    "def handler(event, context):\n"
    "    print('RIDMARK ' + event['mark'] + ' ' + context.aws_request_id)\n"
    "    return {'mark': event['mark']}\n"
)
_REFUSAL = (
    "InvalidRequestContentException",
    "Invalid Request ID: The 'x-amzn-RequestId' header must be a valid UUID format string.",
)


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
                    budget_s: float = 180.0) -> None:
    """Delete ``name`` until several consecutive reads find it gone; a late flush recreates it."""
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


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _with_request_id(lam, value: str):
    """Send ``value`` as an unsigned x-amzn-RequestId header on every Invoke from ``lam``."""

    def add(request, **_):
        request.headers["x-amzn-RequestId"] = value

    lam.meta.events.register("before-send.lambda.Invoke", add)
    return lam


def _create_function(lam, name: str, role_arn: str) -> dict:
    """CreateFunction, retried while the new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "cannot be assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"role for {name} never became assumable by Lambda")


def _marks(logs, group: str, mark: str) -> list[str]:
    """Request ids the handler logged for ``mark`` so far."""
    try:
        events = logs.filter_log_events(
            logGroupName=group, filterPattern=f'"RIDMARK {mark} "'
        ).get("events", [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return sorted({e["message"].split()[2] for e in events if e["message"].startswith("RIDMARK ")})


def _wait_logged(logs, group: str, mark: str, cap: float) -> tuple[float, list[str]]:
    start = time.monotonic()
    while True:
        seen = _marks(logs, group, mark)
        if seen:
            return time.monotonic() - start, seen
        if time.monotonic() - start > cap:
            raise AssertionError(f"the handler never logged {mark!r} within {cap}s")
        time.sleep(2)


def _invoke(lam, fn: str, mark: str) -> dict:
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"mark": mark}).encode())
    body = json.loads(resp["Payload"].read())
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke with mark {mark!r} answered {resp['StatusCode']!r} {resp.get('FunctionError')!r}: {body!r}"
    )
    assert body == {"mark": mark}, f"handler returned {body!r} for mark {mark!r}"
    return resp


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A synchronous Invoke whose x-amzn-RequestId header is not a UUID is refused before the
    handler runs; the same event with a UUID there runs, under that UUID as its request id.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-behav-ridneg-")
    role = ctx.unique_name("sim2real-behav-ridneg-role-")
    group = f"/aws/lambda/{fn}"

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_BASIC),
                             "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))

    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    left = ctx.time_left()
    cap = 120.0 if left is None else max(20.0, min(120.0, left / 4))

    chosen = str(uuid.uuid4())
    control = _invoke(_with_request_id(ctx.client("lambda"), chosen), fn, "control")
    latency, control_ids = _wait_logged(logs, group, "control", cap)
    named = control["ResponseMetadata"]["RequestId"]
    assert named == chosen, f"Invoke named request id {named!r}, not the {chosen!r} the caller sent"
    assert control_ids == [chosen], (
        f"the control ran under request ids {control_ids!r}, not the {chosen!r} the caller sent"
    )

    bad = _with_request_id(ctx.client("lambda"), "not-a-uuid")
    try:
        result = bad.invoke(FunctionName=fn, Payload=json.dumps({"mark": "refused"}).encode())
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"Invoke with a non-UUID request id header succeeded: {result['StatusCode']!r}")
    assert got == _REFUSAL, f"Invoke with a non-UUID request id header was refused with {got!r}"

    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    leaked: list[str] = []
    while not leaked and time.monotonic() < deadline:
        leaked = _marks(logs, group, "refused")
        time.sleep(2)
    assert leaked == [], f"the refused event reached the handler as request(s) {leaked!r}"

    resent = str(uuid.uuid4())
    _invoke(_with_request_id(ctx.client("lambda"), resent), fn, "refused")
    _, after = _wait_logged(logs, group, "refused", cap)
    assert after == [resent], f"the resent event ran under request ids {after!r}, not {resent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
