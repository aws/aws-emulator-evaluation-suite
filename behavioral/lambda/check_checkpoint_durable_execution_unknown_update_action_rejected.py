"""checkpoint-durable-execution-unknown-update-action-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "checkpoint-durable-execution-unknown-update-action-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def shout(step_context, word):
    return word.upper()


@durable_execution
def entry(event, context: DurableContext):
    return {"loud": context.step(shout(event["word"]))}
'''
_DURABLE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy"
_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}
# Base64-shaped, so it satisfies the CheckpointToken pattern, but never issued by Lambda.
_UNISSUED_TOKEN = "bm90LWEtcmVhbC10b2tlbg=="


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone_codes):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=5.0, budget_s=150.0):
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("loud.py", _SOURCE)
    return buf.getvalue()


def _exec_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ckpt-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
             "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_DURABLE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_DURABLE_POLICY), "NoSuchEntity"
    ))
    return arn


def _durable_function(ctx, lam, role_arn) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-ckpt-fn-")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    # A role created moments ago is not yet assumable by Lambda: bounded retry with backoff.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="loud.entry",
                Code={"ZipFile": _package()},
                Timeout=30,
                DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 45}
    )
    return name, lam.publish_version(FunctionName=name)["Version"]


def _history(lam, arn) -> list:
    events, marker = [], None
    for _ in range(20):
        kwargs = {"DurableExecutionArn": arn}
        if marker:
            kwargs["Marker"] = marker
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return events
    raise AssertionError("GetDurableExecutionHistory kept returning a NextMarker")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CheckpointDurableExecution refuses an update whose Action is outside START, SUCCEED, FAIL,
    RETRY and CANCEL at input validation, ahead of the token check a legal Action reaches."""
    lam = ctx.client("lambda")
    raw = ctx.client("lambda", config=Config(parameter_validation=False))

    fn, version = _durable_function(ctx, lam, _exec_role(ctx))
    started = lam.invoke(
        FunctionName=fn, Qualifier=version, Payload=json.dumps({"word": "quiet"}).encode()
    )
    arn = started.get("DurableExecutionArn")
    assert arn, f"Invoke of a durable function carried no DurableExecutionArn: {sorted(started)!r}"

    deadline = time.monotonic() + 120
    while True:
        execution = lam.get_durable_execution(DurableExecutionArn=arn)
        if execution["Status"] in _TERMINAL:
            break
        assert time.monotonic() < deadline, f"execution still {execution['Status']!r} after 120 s"
        time.sleep(3)
    assert execution["Status"] == "SUCCEEDED", (
        f"the execution ended {execution['Status']!r}: {execution.get('Error')!r}"
    )
    assert json.loads(execution["Result"]) == {"loud": "QUIET"}, (
        f"the handler's step produced {execution.get('Result')!r}"
    )
    before = _history(lam, arn)

    def checkpoint(action):
        update = {"Id": "probe-step", "Type": "STEP", "Action": action, "Name": "probe"}
        return lambda: raw.checkpoint_durable_execution(
            DurableExecutionArn=arn, CheckpointToken=_UNISSUED_TOKEN, Updates=[update]
        )

    # Legal neighbour: the same request with Action START passes validation and is refused on
    # the token, so the refusal below is about the Action alone.
    neighbour = _refusal(checkpoint("START"))
    assert neighbour == ("InvalidParameterValueException", "Invalid checkpoint token"), (
        f"a legal Action with an unissued token was answered {neighbour!r}"
    )
    unknown = _refusal(checkpoint("PAUSE"))
    assert unknown == (
        "ValidationException",
        "1 validation error detected: Value 'PAUSE' at 'updates.1.member.action' failed to "
        "satisfy constraint: Member must satisfy enum value set: [SUCCEED, START, RETRY, CANCEL, FAIL]",
    ), f"Action PAUSE was answered {unknown!r}"

    after = _history(lam, arn)
    assert len(after) == len(before), (
        f"the refused checkpoints changed the history from {len(before)} to {len(after)} events"
    )
    final = lam.get_durable_execution(DurableExecutionArn=arn)
    assert (final["Status"], json.loads(final["Result"])) == ("SUCCEEDED", {"loud": "QUIET"}), (
        f"after the refusals the execution reads {final['Status']!r} with {final.get('Result')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
