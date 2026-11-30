"""durable-execution-data-decrypts-for-a-caller-granted-kms-decrypt."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-execution-data-decrypts-for-a-caller-granted-kms-decrypt"
GROUP = "durable-encryption"
SERVICES = ["kms", "lambda"]

_TAG_KEY, _TAG_VALUE = "sim2real", "durable-caller-reads"

_DURABLE_SRC = """
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def tally(step_context, numbers, word):
    return {"total": sum(numbers), "backwards": word[::-1]}


@durable_execution
def handler(event, context: DurableContext):
    return context.step(tally(event["numbers"], event["word"]))
"""

# The durable runtime's own calls only; with no CloudWatch Logs grant no log group is created.
_EXEC_ACTIONS = ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"]
_READ_ACTIONS = ["lambda:GetDurableExecution", "lambda:GetDurableExecutionHistory"]
_ROLE_NOT_ASSUMABLE = "The role defined for the function cannot be assumed by Lambda."
_BAD_PRINCIPAL = "Policy contains a statement with one or more invalid principals."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 2, interval_s: float = 1.0,
                    budget_s: float = 20.0) -> None:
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(got)!r}")


def _untyped(node):
    """Decode a step checkpoint's typed value ({"t": tag, "v": value}) into plain JSON data."""
    tag, value = node["t"], node["v"]
    if tag == "m":
        return {k: _untyped(v) for k, v in value.items()}
    if tag in ("i", "s"):
        return value
    raise AssertionError(f"step checkpoint carried an unexpected value tag {tag!r}")


def _retry(fn, codes: tuple[str, ...], attempts: int = 10):
    """Call ``fn``, retrying with backoff only while IAM changes propagate (``codes``)."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _new_role(ctx, iam, prefix: str, trust_principal: dict) -> tuple[str, str]:
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": trust_principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": _TAG_KEY, "Value": _TAG_VALUE}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return name, arn


def _put_inline(ctx, iam, role: str, statements: list) -> None:
    doc = {"Version": "2012-10-17", "Statement": statements}
    iam.put_role_policy(RoleName=role, PolicyName="durable-access", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="durable-access"), "NoSuchEntity"
    ))


def _assumed_lambda(ctx, role_arn: str, retries: int):
    sts = ctx.client("sts")
    creds = _retry(lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName="durable-reader", DurationSeconds=900
    )["Credentials"], ("AccessDenied",))
    return ctx.client("lambda", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }, config=Config(retries={"max_attempts": retries, "mode": "standard"}))


def _function_gone(lam, name: str, wait_s: float) -> None:
    """Delete the function unless already gone, then poll until GetFunction answers not-found."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + wait_s
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function still readable {wait_s:.0f} s after DeleteFunction")
        time.sleep(2)


def _retire_key(kms, key_id: str, state: dict) -> None:
    """Schedule the key's deletion once, and only after its function is confirmed gone."""
    if state["key_retired"]:
        return
    if not state["function_gone"]:
        raise AssertionError("key left enabled: the function using it was not confirmed deleted")
    kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    state["key_retired"] = True


def _retire(lam, kms, name: str, key_id: str, state: dict, wait_s: float) -> None:
    """Delete the function, wait until it is gone, then retire its key."""
    if not state["function_gone"]:
        _function_gone(lam, name, wait_s)
        state["function_gone"] = True
    _retire_key(kms, key_id, state)


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, never under half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _durable_execution(ctx, lam, iam, kms, logs):
    """A finished durable execution under a key of its own: (arn, key arn, input, result, retire)."""
    exec_role, exec_arn = _new_role(ctx, iam, "sim2real-xsvc-durexec-",
                                    {"Service": "lambda.amazonaws.com"})
    _put_inline(ctx, iam, exec_role, [{"Effect": "Allow", "Action": _EXEC_ACTIONS, "Resource": "*"}])

    key_policy = {"Version": "2012-10-17", "Statement": [
        {"Sid": "AccountAdministers", "Effect": "Allow",
         "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}, "Action": "kms:*", "Resource": "*"},
        {"Sid": "LambdaEncryptsDurableData", "Effect": "Allow",
         "Principal": {"Service": "lambda.amazonaws.com"},
         "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*",
         "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
        {"Sid": "ExecutionRoleReadsState", "Effect": "Allow", "Principal": {"AWS": exec_arn},
         "Action": "kms:Decrypt", "Resource": "*"},
    ]}

    def make_key():
        try:
            return kms.create_key(Description="sim2real durable execution data key",
                                  Policy=json.dumps(key_policy),
                                  Tags=[{"TagKey": _TAG_KEY, "TagValue": _TAG_VALUE}])["KeyMetadata"]
        except ClientError as exc:
            if exc.response["Error"]["Message"] == _BAD_PRINCIPAL:
                exc.response["Error"]["Code"] = "PrincipalNotYetVisible"
            raise

    name = ctx.unique_name("sim2real-xsvc-durfn-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    key = _retry(make_key, ("PrincipalNotYetVisible",))
    key_id, key_arn = key["KeyId"], key["Arn"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", key_id), (
        "CreateKey returned a key id that is not a UUID"
    )
    assert re.fullmatch(rf"arn:aws[a-z-]*:kms:{ctx.region}:{ctx.account}:key/{key_id}", key_arn), (
        "CreateKey returned a key ARN not of the kms key form for this region and account"
    )
    state = {"function_gone": False, "key_retired": False}
    ctx.on_cleanup(lambda k=key_id: _retire_key(kms, k, state))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("durable.py", _DURABLE_SRC)

    def make_function():
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=exec_arn, Handler="durable.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=30, MemorySize=128,
                DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1, "KMSKeyArn": key_arn},
                Tags={_TAG_KEY: _TAG_VALUE},
            )
        except ClientError as exc:
            if exc.response["Error"]["Message"] == _ROLE_NOT_ASSUMABLE:
                exc.response["Error"]["Code"] = "RoleNotYetAssumable"
            raise

    try:
        _retry(make_function, ("RoleNotYetAssumable",))
    except ClientError:
        state["function_gone"] = True
        raise
    ctx.on_cleanup(lambda n=name, k=key_id: _retire(lam, kms, n, k, state, 40))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    version = lam.publish_version(FunctionName=name)["Version"]
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, Qualifier=version, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    word = ctx.unique_name("w")
    sent = {"numbers": [7, 11, 13, 17], "word": word}
    outcome = {"total": 48, "backwards": word[::-1]}
    execution = ctx.unique_name("run")
    invoked = lam.invoke(FunctionName=name, Qualifier=version, InvocationType="RequestResponse",
                         Payload=json.dumps(sent).encode(), DurableExecutionName=execution)
    assert "FunctionError" not in invoked, f"durable handler raised: {invoked['Payload'].read()!r}"
    arn = invoked["DurableExecutionArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:lambda:{ctx.region}:{ctx.account}:function:{re.escape(name)}:{version}"
        rf"/durable-execution/{re.escape(execution)}/[a-zA-Z0-9_-]+", arn
    ), "the DurableExecutionArn does not name this function version and execution in the durable-execution form"

    timeout_s = _budget_s(ctx, 120, 60)
    deadline = time.monotonic() + timeout_s
    while True:
        status = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=False)["Status"]
        if status in ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"):
            break
        if time.monotonic() > deadline:
            if timeout_s < 120:
                raise TimeoutError(
                    f"durable execution still {status!r}: the run budget ended first; not graded"
                )
            raise AssertionError(f"durable execution still {status!r} after its wait")
        time.sleep(2)
    assert status == "SUCCEEDED", f"durable execution ended {status!r}, expected 'SUCCEEDED'"
    return arn, key_arn, sent, outcome, lambda: _retire(
        lam, kms, name, key_id, state, max(30, min(300, ctx.time_left() - 90)))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A caller granted kms:Decrypt on a durable function's key reads the execution's decrypted
    input, step result and final result through GetDurableExecution and its history, each equal
    to what the invoke sent and the handler computed.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-encryption.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    logs = ctx.client("logs")

    arn, key_arn, sent, outcome, retire = _durable_execution(ctx, lam, iam, kms, logs)

    reader_role, reader_arn = _new_role(ctx, iam, "sim2real-xsvc-durread-",
                                        {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    _put_inline(ctx, iam, reader_role, [
        {"Effect": "Allow", "Action": _READ_ACTIONS, "Resource": "*"},
        {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arn}])
    reader = _assumed_lambda(ctx, reader_arn, retries=3)
    propagating = ("AccessDeniedException", "KMSAccessDeniedException")

    full = _retry(lambda: reader.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True),
                  propagating)
    assert full["ExecutionDataIncluded"] is True, (
        f"ExecutionDataIncluded was {full.get('ExecutionDataIncluded')!r} with data requested"
    )
    assert full["Status"] == "SUCCEEDED", f"execution status read as {full['Status']!r}"
    assert full["DurableConfig"].get("KMSKeyArn") == key_arn, "DurableConfig did not name the execution's key"
    assert json.loads(full["InputPayload"]) == sent, (
        f"decrypted InputPayload {full['InputPayload']!r} differs from the invoke payload"
    )
    assert json.loads(full["Result"]) == outcome, f"decrypted Result {full['Result']!r}, expected {outcome!r}"

    events = _retry(lambda: reader.get_durable_execution_history(
        DurableExecutionArn=arn, IncludeExecutionData=True), propagating)["Events"]
    by_type = {}
    for event in events:
        by_type.setdefault(event["EventType"], []).append(event)
    started = by_type.get("ExecutionStarted", [])
    stepped = by_type.get("StepSucceeded", [])
    finished = by_type.get("ExecutionSucceeded", [])
    assert (len(started), len(stepped), len(finished)) == (1, 1, 1), (
        f"history event types were {[e['EventType'] for e in events]!r}"
    )
    assert json.loads(started[0]["ExecutionStartedDetails"]["Input"]["Payload"]) == sent, (
        "the ExecutionStarted event's decrypted input differs from the invoke payload"
    )
    step_payload = stepped[0]["StepSucceededDetails"]["Result"]["Payload"]
    assert _untyped(json.loads(step_payload)) == outcome, (
        f"the step's decrypted result {step_payload!r} differs from what the handler computed"
    )
    assert json.loads(finished[0]["ExecutionSucceededDetails"]["Result"]["Payload"]) == outcome, (
        f"the execution's decrypted result was {finished[0]['ExecutionSucceededDetails']['Result']!r}"
    )


    # The function is deleted before its key is retired, and deletion of a durable function
    # completes in the background, so the wait runs here rather than in the cleanup budget.
    retire()

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
