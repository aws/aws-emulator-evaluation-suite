"""checkpoint-durable-execution-wait-seconds-outside-range-rejected."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "checkpoint-durable-execution-wait-seconds-outside-range-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_POLICIES = (
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy",
)
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_HANDLER = '''
from aws_durable_execution_sdk_python import durable_execution, durable_step


@durable_step
def tally(step_context, items):
    return len(items)


@durable_execution
def handler(event, context):
    return {"count": context.step(tally(event["items"]))}
'''
# A well-formed token the service never issued: a range-valid update is refused for it instead.
_FOREIGN_TOKEN = base64.b64encode(b"token-not-issued-for-this-execution").decode()
_LONGEST_WAIT = 31622400


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    for attempt in range(8):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] == "InvalidParameterValueException"
                    and "cannot be assumed" in err.get("Message", "") and attempt < 7):
                time.sleep(min(2 ** attempt, 10))  # IAM propagation exposes no condition
                continue
            raise
    raise AssertionError("unreachable")


def _history(lam, arn: str) -> list:
    events, marker = [], None
    while True:
        kwargs = {"DurableExecutionArn": arn}
        if marker:
            kwargs["Marker"] = marker
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page.get("Events", []))
        marker = page.get("NextMarker")
        if not marker:
            return events


def _wait_update(seconds: int) -> list:
    return [{"Id": "pause-1", "Type": "WAIT", "Action": "START",
             "WaitOptions": {"WaitSeconds": seconds}}]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CheckpointDurableExecution refuses a WAIT update of 0 or 31622401 seconds as invalid input,
    while 1 and 31622400 pass validation and reach the token check; history stays unchanged.
    """
    lam = ctx.client("lambda")
    raw = ctx.client("lambda", config=Config(parameter_validation=False))
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-ckptwait-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    for policy in _POLICIES:
        iam.attach_role_policy(RoleName=role_name, PolicyArn=policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: iam.detach_role_policy(RoleName=role_name, PolicyArn=p),
            "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-ckptwait-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(
        lam, FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _package()}, Timeout=30, Tags={"sim2real": CHECK},
        DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 45})
    version = lam.publish_version(FunctionName=fn)["Version"]

    out = lam.invoke(FunctionName=fn, Qualifier=version,
                     Payload=json.dumps({"items": ["a", "b", "c"]}).encode())
    body = json.loads(out["Payload"].read())
    assert "FunctionError" not in out, f"the durable invocation failed: {body!r}"
    assert body == {"count": 3}, f"the durable handler returned {body!r}, expected a count of 3"
    arn = out.get("DurableExecutionArn")
    assert arn, "the durable invocation returned no DurableExecutionArn"
    before = _history(lam, arn)
    assert before, "the finished durable execution has no history events"

    def checkpoint(seconds: int):
        return _refusal(lambda: raw.checkpoint_durable_execution(
            DurableExecutionArn=arn, CheckpointToken=_FOREIGN_TOKEN,
            Updates=_wait_update(seconds)))

    token_refused = ("InvalidParameterValueException", "Invalid checkpoint token")
    for legal in (1, _LONGEST_WAIT):
        got = checkpoint(legal)
        assert got == token_refused, f"WaitSeconds {legal} was answered {got!r}"

    below = checkpoint(0)
    assert below == ("ValidationException", (
        "1 validation error detected: Value '0' at 'updates.1.member.waitOptions.waitSeconds' "
        "failed to satisfy constraint: Member must have value greater than or equal to 1"
    )), f"WaitSeconds 0 was answered {below!r}"
    above = checkpoint(_LONGEST_WAIT + 1)
    assert above == ("ValidationException", (
        f"1 validation error detected: Value '{_LONGEST_WAIT + 1}' at "
        "'updates.1.member.waitOptions.waitSeconds' failed to satisfy constraint: "
        f"Member must have value less than or equal to {_LONGEST_WAIT}"
    )), f"WaitSeconds {_LONGEST_WAIT + 1} was answered {above!r}"

    after = _history(lam, arn)
    assert after == before, (
        f"refused checkpoints changed the history from {len(before)} to {len(after)} event(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
