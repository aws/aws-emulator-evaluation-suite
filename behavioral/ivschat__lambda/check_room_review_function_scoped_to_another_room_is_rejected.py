"""room-review-function-scoped-to-another-room-is-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "room-review-function-scoped-to-another-room-is-rejected"
GROUP = "message-review"
SERVICES = ["ivschat", "lambda"]

_HANDLER = '''
def handler(event, context):
    return {"ReviewResult": "ALLOW", "Content": event.get("Content", "")}
'''

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_REFUSAL = "Request member: uri failed to satisfy the constraints: invalid lambda permission"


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
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _create_handler(ctx, iam, lam, logs, fn_name: str) -> str:
    """A Python function under a role of its own."""
    role = iam.create_role(
        RoleName=fn_name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda n=fn_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    ctx.on_cleanup(lambda n=fn_name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    fn_arn = None
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Handler="index.handler",
                Role=role["Arn"], Code={"ZipFile": _zip(_HANDLER)}, MemorySize=512,
                Timeout=3, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # a new role is refused until Lambda can assume it
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda n=fn_name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return fn_arn


def _error(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _grant(lam, fn_name: str, sid: str, room_arn: str, account: str) -> None:
    lam.add_permission(
        FunctionName=fn_name, StatementId=sid, Action="lambda:InvokeFunction",
        Principal="ivschat.amazonaws.com", SourceArn=room_arn, SourceAccount=account,
    )


def _attach_until_accepted(ivschat, room_arn: str, handler: dict) -> None:
    """UpdateRoom with ``handler``, retried while a just-added invoke permission propagates."""
    for attempt in range(8):
        try:
            ivschat.update_room(identifier=room_arn, messageReviewHandler=handler)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err["Message"]) != ("ValidationException", _REFUSAL) or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A room refuses a review function whose invoke permission names only another room's ARN as
    source, leaves its handler unset, and accepts the same function once a grant names it.

    Reference: https://docs.aws.amazon.com/ivs/latest/ChatUserGuide/security-iam.html
    """
    ivschat = ctx.client("ivschat")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn_name = ctx.unique_name("sim2real-xsvc-ivsscope")
    fn_arn = _create_handler(ctx, iam, lam, logs, fn_name)

    rooms = []
    for label in ("granted", "other"):
        arn = ivschat.create_room(
            name=ctx.unique_name(f"sim2real-xsvc-{label}"), tags={"sim2real": CHECK}
        )["arn"]
        ctx.on_cleanup(_teardown(lambda a=arn: ivschat.delete_room(identifier=a),
                                 "ResourceNotFoundException"))
        rooms.append(arn)
    granted, other = rooms
    handler = {"uri": fn_arn, "fallbackResult": "ALLOW"}

    _grant(lam, fn_name, "granted-room", granted, ctx.account)
    _attach_until_accepted(ivschat, granted, handler)
    got = ivschat.get_room(identifier=granted).get("messageReviewHandler")
    assert got == handler, f"the granted room shows handler {got!r}, expected {handler!r}"

    code, message = _error(lambda: ivschat.update_room(
        identifier=other, messageReviewHandler=handler))
    assert code == "ValidationException", f"the ungranted room answered {code!r}: {message!r}"
    assert message == _REFUSAL, f"the refusal message was {message!r}, expected {_REFUSAL!r}"
    unset = ivschat.get_room(identifier=other).get("messageReviewHandler") or {}
    assert not unset.get("uri"), f"the refused room still took handler {unset!r}"

    _grant(lam, fn_name, "other-room", other, ctx.account)
    _attach_until_accepted(ivschat, other, handler)
    got = ivschat.get_room(identifier=other).get("messageReviewHandler")
    assert got == handler, f"once granted, the room shows handler {got!r}, expected {handler!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
