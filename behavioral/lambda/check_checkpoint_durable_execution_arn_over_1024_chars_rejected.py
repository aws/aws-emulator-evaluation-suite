"""checkpoint-durable-execution-arn-over-1024-chars-rejected."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "checkpoint-durable-execution-arn-over-1024-chars-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_WORKFLOW = '''
from aws_durable_execution_sdk_python import durable_execution, durable_step


@durable_step
def label(step_context, word):
    return word.upper()


@durable_execution
def handler(event, context):
    return {"label": context.step(label(event["word"]))}
'''
_POLICIES = ("arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy",)
# Well-formed base64, so only the checkpoint token's currency is in question, never its shape.
_STALE = base64.b64encode(b"sim2real-not-the-current-token").decode()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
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


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("flow.py", _WORKFLOW)
    return buf.getvalue()


def _own_role(ctx, iam) -> str:
    """A durable-execution role; delete and each detach are registered as they are made."""
    name = ctx.unique_name("sim2real-ckpt-arn-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in _POLICIES:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return arn


def _create_function(lam, name: str, role_arn: str) -> None:
    """CreateFunction, waiting out the window in which a new role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="flow.handler",
                Code={"ZipFile": _archive()}, Tags={"sim2real": CHECK}, Timeout=30,
                DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
            )
            return
        except ClientError as exc:
            assumable = "cannot be assumed" not in exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or assumable:
                raise
            if attempt == 9:
                raise
            # IAM propagation exposes no condition to poll; back off and retry the create.
            time.sleep(delay)
            delay = min(delay * 2, 16.0)


def _terminal_status(lam, arn: str) -> str:
    """Poll GetDurableExecution until the execution leaves RUNNING."""
    for _ in range(20):
        status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
        if status != "RUNNING":
            return status
        time.sleep(2)
    raise AssertionError("durable execution still RUNNING after 20 polls")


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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CheckpointDurableExecution bounds DurableExecutionArn at 1024 characters: 1025 is refused
    at validation, exactly 1024 passes it to the service's own ARN check; history holds.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    role_arn = _own_role(ctx, iam)
    fn = ctx.unique_name("sim2real-ckpt-arn-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    version = lam.publish_version(FunctionName=fn)["Version"]

    out = lam.invoke(FunctionName=fn, Qualifier=version,
                     Payload=json.dumps({"word": "parity"}).encode())
    body = json.loads(out["Payload"].read())
    assert body == {"label": "PARITY"}, f"the durable handler returned {body!r}"
    arn = out.get("DurableExecutionArn")
    assert arn, f"Invoke of a durable function named no DurableExecutionArn: {sorted(out)!r}"
    status = _terminal_status(lam, arn)
    assert status == "SUCCEEDED", f"durable execution ended {status!r}"
    before = _history(lam, arn)
    assert before, "a finished durable execution has an empty history"

    got = _refusal(lambda: lam.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=_STALE))
    assert got == ("InvalidParameterValueException", "Invalid checkpoint token"), (
        f"a stale checkpoint token on the real execution was answered {got!r}"
    )

    # A well-formed execution ARN of this function and version, padded in its last segment.
    stem = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:{version}/durable-execution/x/"
    at_bound = stem + "a" * (1024 - len(stem))
    over = at_bound + "a"
    assert (len(at_bound), len(over)) == (1024, 1025), (len(at_bound), len(over))

    got = _refusal(lambda: lam.checkpoint_durable_execution(
        DurableExecutionArn=over, CheckpointToken=_STALE))
    assert got == ("ValidationException",
                   f"1 validation error detected: Value '{over}' at 'durableExecutionArn' failed "
                   "to satisfy constraint: Member must have length less than or equal to 1024"), (
        f"a 1025-character DurableExecutionArn was answered {got!r}"
    )

    got = _refusal(lambda: lam.checkpoint_durable_execution(
        DurableExecutionArn=at_bound, CheckpointToken=_STALE))
    assert got == ("InvalidParameterValueException", f"Invalid durable execution arn: '{at_bound}'"), (
        f"a 1024-character DurableExecutionArn naming no execution was answered {got!r}"
    )

    after = _history(lam, arn)
    assert after == before, (
        f"refused checkpoints changed the history from {len(before)} to {len(after)} events"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
