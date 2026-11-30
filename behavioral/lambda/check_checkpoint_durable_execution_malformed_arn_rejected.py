"""checkpoint-durable-execution-malformed-arn-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'checkpoint-durable-execution-malformed-arn-rejected'
GROUP = 'durable_execution'
SERVICES = ['lambda']

RUNTIME = "python3.13"
POLICIES = (
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy",
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
)

HANDLER = """
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def longest(step_context, words):
    return max(words, key=len)


@durable_execution
def handler(event, context: DurableContext):
    return {"longest": context.step(longest(event["words"]))}
"""


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, text in files.items():
            zf.writestr(path, text)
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


def _reap_log_group(logs, name: str, *, reads: int = 2, interval_s: float = 3.0,
                    budget_s: float = 30.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _execution_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-behav-ckrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in POLICIES:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return arn


def _create_function(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = (err["Code"] == "InvalidParameterValueException"
                           and "cannot be assumed" in err.get("Message", ""))
            if not propagating or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 15.0)
    raise AssertionError("unreachable")


def _history(lam, arn: str) -> list:
    """Every (EventType, Name) in the execution's history, across pages."""
    events, marker = [], None
    while True:
        kwargs = dict(DurableExecutionArn=arn)
        if marker:
            kwargs["Marker"] = marker
        page = lam.get_durable_execution_history(**kwargs)
        events += [(e.get("EventType"), e.get("Name")) for e in page["Events"]]
        marker = page.get("NextMarker")
        if not marker:
            return events


def _execution_arn(lam, fn: str, version: str, execution: str) -> str:
    """The ARN of the named execution once it is listed SUCCEEDED, polled within a bound."""
    for _ in range(25):
        page = lam.list_durable_executions_by_function(
            FunctionName=fn, DurableExecutionName=execution)
        done = [e["DurableExecutionArn"] for e in page.get("DurableExecutions", [])
                if e.get("DurableExecutionName") == execution and e.get("Status") == "SUCCEEDED"]
        if done:
            return done[0]
        time.sleep(2)
    raise AssertionError(f"execution {execution} of version {version} never listed as SUCCEEDED")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CheckpointDurableExecution refuses an ARN that names a function version but no durable
    execution, leaving a completed execution's checkpointed history and result unchanged.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    role_arn = _execution_role(ctx, iam)

    fn = ctx.unique_name("sim2real-behav-ckfn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(
        lam, FunctionName=fn, Runtime=RUNTIME, Role=role_arn, Handler="app.handler",
        Code={"ZipFile": _zip({"app.py": HANDLER})}, Timeout=30, MemorySize=128,
        DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    version = lam.publish_version(FunctionName=fn)["Version"]
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, Qualifier=version,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    execution = ctx.unique_name("sim2real-behav-ck-")
    words = ["fig", "persimmon", "kiwi"]
    lam.invoke(FunctionName=fn, Qualifier=version, InvocationType="Event",
               DurableExecutionName=execution, Payload=json.dumps({"words": words}).encode())
    arn = _execution_arn(lam, fn, version, execution)
    assert arn.startswith(
        f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:{version}/durable-execution/"
        f"{execution}/"
    ), f"the execution ARN has an unexpected shape: {arn!r}"
    result = json.loads(lam.get_durable_execution(DurableExecutionArn=arn)["Result"])
    assert result == {"longest": "persimmon"}, f"the execution returned {result!r}"
    before = _history(lam, arn)
    assert any(name == "longest" for _, name in before), (
        f"the history holds no checkpoint of the step: {before!r}"
    )

    # A function version ARN without the /durable-execution/<name>/<id> suffix.
    no_execution = f"arn:aws:lambda:{ctx.region}:111122223333:function:orders:1"
    token = "c2ltMnJlYWwtY2hlY2twb2ludA=="
    got = _refusal(lambda: lam.checkpoint_durable_execution(
        DurableExecutionArn=no_execution, CheckpointToken=token))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{no_execution}' at 'durableExecutionArn' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: "
        "arn:([a-zA-Z0-9-]+):lambda:([a-zA-Z0-9-]+):(\\d{12}):function:([a-zA-Z0-9_-]+):"
        "(\\$LATEST(?:\\.PUBLISHED)?|[0-9]+)/durable-execution/([a-zA-Z0-9_-]+)/([a-zA-Z0-9_-]+)",
    )
    assert got == expected, f"an ARN with no execution was answered {got!r}, expected {expected!r}"

    # The well-formed ARN of the finished execution passes the pattern and is judged on its token.
    got = _refusal(lambda: lam.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=token))
    expected = ("InvalidParameterValueException", "Invalid checkpoint token")
    assert got == expected, f"a well-formed ARN with a foreign token was answered {got!r}"

    after = _history(lam, arn)
    assert after == before, f"the refused checkpoints changed the history: {before!r} -> {after!r}"
    final = lam.get_durable_execution(DurableExecutionArn=arn)
    assert final["Status"] == "SUCCEEDED", f"the execution ended {final['Status']!r}"
    assert json.loads(final["Result"]) == {"longest": "persimmon"}, (
        f"the execution's result changed to {final.get('Result')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
