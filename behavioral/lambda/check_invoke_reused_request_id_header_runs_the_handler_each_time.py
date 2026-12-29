"""invoke-reused-request-id-header-runs-the-handler-each-time."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-reused-request-id-header-runs-the-handler-each-time"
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """Invoke does not deduplicate on the caller's x-amzn-RequestId: two Invokes carrying one UUID
    each run the handler on their own event, and both run under that UUID as their request id.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-behav-ridreuse-")
    role = ctx.unique_name("sim2real-behav-ridreuse-role-")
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
    for mark in ("first", "second"):
        resp = _with_request_id(ctx.client("lambda"), chosen).invoke(
            FunctionName=fn, Payload=json.dumps({"mark": mark}).encode()
        )
        body = json.loads(resp["Payload"].read())
        named = resp["ResponseMetadata"]["RequestId"]
        assert (resp["StatusCode"], resp.get("FunctionError"), body) == (200, None, {"mark": mark}), (
            f"the {mark} Invoke answered {resp['StatusCode']!r} {resp.get('FunctionError')!r}: {body!r}"
        )
        assert named == chosen, f"the {mark} Invoke named request id {named!r}, not {chosen!r}"

    for mark in ("first", "second"):
        _, ran = _wait_logged(logs, group, mark, cap)
        assert ran == [chosen], f"the {mark} event ran under request ids {ran!r}, not {chosen!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
