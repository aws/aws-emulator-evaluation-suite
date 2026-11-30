"""durable-checkpoint-update-payload-over-six-mebibytes-rejected."""

from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-checkpoint-update-payload-over-six-mebibytes-rejected"
GROUP = "durable_execution"
SERVICES = ["lambda"]

PAYLOAD_MAX = 6291456  # 6 MiB, the OperationUpdate.Payload length bound
# Well-formed for the token pattern, but never issued by the service.
FOREIGN_TOKEN = base64.b64encode(b"sim2real checkpoint token never issued").decode("ascii")

SOURCE = """\
from aws_durable_execution_sdk_python import durable_execution, durable_step


@durable_step
def tally(step_context, n):
    return n + 1


@durable_execution
def handler(event, context):
    return {"tally": context.step(tally(event["n"]))}
"""


def _bundle(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 25.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _durable_role(ctx, iam) -> str:
    """A role only Lambda may assume, with logging and the durable-execution managed policy."""
    name = ctx.unique_name("sim2real-ckpt-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in ("arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
                   "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy"):
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(_teardown(lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p),
                                 "NoSuchEntity"))
    return arn


def _delete_function(lam, name: str, *, polls: int = 15, interval_s: float = 1.5) -> None:
    """Delete the function and wait until GetFunction no longer finds it.

    A durable function passes through a Deleting state before it is gone.
    """
    _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")()
    for _ in range(polls):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(interval_s)
    raise AssertionError(f"function {name} still readable after delete")


def _durable_function(ctx, lam, logs, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-ckpt-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    # A just-created role is refused until IAM propagates it; retry only that refusal.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _bundle(SOURCE)}, MemorySize=256, Timeout=30,
                DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise AssertionError(f"role never became assumable by Lambda: {err!r}") from None
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _delete_function(lam, name))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _checkpoint(lam, arn: str, size: int):
    update = {"Id": "sim2real-oversize", "Type": "STEP", "Action": "SUCCEED", "Payload": "p" * size}
    return lambda: lam.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=FOREIGN_TOKEN, Updates=[update])


@tags("axis:rejection", "plane:data", "dp:api", "concern:negative-classes", "concern:data-plane",
      "cap:c3")
def run(ctx) -> None:
    """CheckpointDurableExecution refuses an update Payload one character over 6 MiB by length,
    before the token is judged; at exactly 6 MiB the same call reaches the token check.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    fn = _durable_function(ctx, lam, logs, _durable_role(ctx, iam))
    version = lam.publish_version(FunctionName=fn)["Version"]
    answer = lam.invoke(FunctionName=fn, Qualifier=version, Payload=json.dumps({"n": 41}).encode())
    result = json.loads(answer["Payload"].read())
    assert (answer["StatusCode"], result) == (200, {"tally": 42}), (
        f"the durable invocation should return tally 42, got {answer['StatusCode']!r} {result!r}"
    )
    arn = answer.get("DurableExecutionArn")
    assert arn, f"a durable invocation should name its execution, response keys {sorted(answer)!r}"
    before = lam.get_durable_execution_history(DurableExecutionArn=arn)["Events"]

    code, message = _refusal(_checkpoint(lam, arn, PAYLOAD_MAX + 1))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'updates.1.member.payload' failed to satisfy "
        f"constraint: Member must have length less than or equal to {PAYLOAD_MAX}",
    )
    assert (code, message) == expected, (
        f"payload of {PAYLOAD_MAX + 1}: expected {expected!r}, got {code!r} {message[:300]!r}"
    )

    # Control: the largest legal payload passes the length bound and meets the token check.
    code, message = _refusal(_checkpoint(lam, arn, PAYLOAD_MAX))
    assert (code, message) == ("InvalidParameterValueException", "Invalid checkpoint token"), (
        f"payload of exactly {PAYLOAD_MAX}: expected the token refusal, got {code!r} {message[:300]!r}"
    )

    after = lam.get_durable_execution_history(DurableExecutionArn=arn)["Events"]
    assert after == before, (
        f"refused checkpoints must leave the history alone: {len(before)} events before, "
        f"{len(after)} after"
    )
    status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    assert status == "SUCCEEDED", f"the finished execution should stay SUCCEEDED, got {status!r}"

    # Delete here, within the check's own budget, so the role outlives the function's Deleting state.
    _delete_function(lam, fn, polls=30, interval_s=5.0)
    gone = _refusal(lambda: lam.get_function(FunctionName=fn))
    want = ("ResourceNotFoundException",
            f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}")
    assert gone == want, f"a deleted function should read as {want[0]!r}, got {gone[0]!r} {gone[1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
