"""checkpoint-update-id-pattern-rejected."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "checkpoint-update-id-pattern-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def triple(step_context, n):
    return n * 3


@durable_execution
def handler(event, context: DurableContext):
    return {"tripled": context.step(triple(event["n"]))}
'''
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_POLICIES = (
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy",
)


def _teardown(undo, *not_found: str):
    """A cleanup that treats only ``not_found`` codes as already gone and raises otherwise."""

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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ckpt-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in _POLICIES:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return arn


def _create_function(lam, name: str, role_arn: str) -> None:
    """Create the durable function, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package()}, Timeout=30, Tags={"sim2real": CHECK},
                DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1},
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))  # IAM propagation exposes no condition to poll
    raise AssertionError("the execution role never became assumable by Lambda")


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


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CheckpointDurableExecution refuses an update Id outside [a-zA-Z0-9-_] at validation,
    while the legal neighbour Id passes validation and reaches the token check; history is untouched.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-ckpt-")

    role_arn = _execution_role(ctx)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    version = lam.publish_version(FunctionName=fn)["Version"]

    out = lam.invoke(FunctionName=fn, Qualifier=version, Payload=json.dumps({"n": 14}).encode())
    payload = json.loads(out["Payload"].read())
    assert out.get("FunctionError") is None, f"the durable invoke failed: {payload!r}"
    assert payload == {"tripled": 42}, f"the durable execution returned {payload!r}"
    arn = out["DurableExecutionArn"]
    status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    assert status == "SUCCEEDED", f"the synchronous durable execution ended {status!r}"
    before = _history(lam, arn)
    assert before, "a completed durable execution has no history events"

    token = base64.b64encode(b"sim2real-not-a-checkpoint-token").decode()
    bad_id = "step one"
    got = _refusal(lambda: lam.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=token,
        Updates=[{"Id": bad_id, "Type": "STEP", "Action": "START"}]))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{bad_id}' at 'updates.1.member.id' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9-_]+",
    ), f"an update Id containing a space gave {got!r}"

    good = _refusal(lambda: lam.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=token,
        Updates=[{"Id": "step-one_2", "Type": "STEP", "Action": "START"}]))
    assert good == ("InvalidParameterValueException", "Invalid checkpoint token"), (
        f"the same call with a legal update Id gave {good!r}"
    )

    after = _history(lam, arn)
    assert after == before, (
        f"refused checkpoints changed the history: {len(before)} events before, {len(after)} after"
    )
    ids = {e.get("Id") for e in after}
    assert bad_id not in ids and "step-one_2" not in ids, (
        f"a refused update Id was recorded in the history: {sorted(map(str, ids))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
