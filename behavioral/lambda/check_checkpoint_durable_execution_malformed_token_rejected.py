"""checkpoint-durable-execution-malformed-token-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "checkpoint-durable-execution-malformed-token-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

RUNTIME = "python3.13"
DURABLE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy"
# The refusal message quotes the token pattern without its anchors.
TOKEN_PATTERN = "[A-Za-z0-9+/]+={0,2}"
# Characters outside the base64 alphabet the token pattern admits.
MALFORMED_TOKEN = "durable*token!"

# The handler speaks the durable invocation contract directly: it checkpoints once with the
# token Lambda handed it, reports what that checkpoint answered, and completes.
HANDLER = '''
import json
import boto3

client = boto3.client("lambda")


def handler(event, context):
    arn = event["DurableExecutionArn"]
    token = event["CheckpointToken"]
    report = {}
    try:
        out = client.checkpoint_durable_execution(DurableExecutionArn=arn, CheckpointToken=token)
        report["issued_token"] = out.get("CheckpointToken")
        report["accepted"] = True
    except Exception as exc:
        report["accepted"] = False
        report["error"] = repr(exc)[:400]
    return {"Status": "SUCCEEDED", "Result": json.dumps(report)}
'''


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the checkpoint to be refused, but it returned {result!r}")


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-behav-durtok-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=DURABLE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=DURABLE_POLICY), "NoSuchEntity"))
    return arn


def _create_function(lam, **kwargs) -> None:
    """CreateFunction, retried while the new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _wait_active(lam, name: str, qualifier: str | None = None) -> None:
    args = {"FunctionName": name, **({"Qualifier": qualifier} if qualifier else {})}
    deadline = time.monotonic() + 120
    while True:
        cfg = lam.get_function_configuration(**args)
        if cfg["State"] == "Active" and cfg.get("LastUpdateStatus") in (None, "Successful"):
            return
        assert cfg["State"] != "Failed", f"function {name} failed to activate: {cfg.get('StateReason')!r}"
        assert time.monotonic() < deadline, f"function {name} still {cfg['State']!r} after 120 s"
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CheckpointDurableExecution refuses a token outside the base64 pattern before any token check,
    while a well-formed stale token reaches the token check and the live token is accepted.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-behav-durtok-")

    role_arn = _role(ctx, iam)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(
        lam, FunctionName=fn, Runtime=RUNTIME, Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _zip(HANDLER)}, Timeout=30, MemorySize=256,
        DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _wait_active(lam, fn)
    version = lam.publish_version(FunctionName=fn)["Version"]
    _wait_active(lam, fn, version)

    resp = lam.invoke(FunctionName=fn, Qualifier=version, Payload=b"{}")
    payload = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"durable invoke answered {resp['StatusCode']!r} {resp.get('FunctionError')!r}: {payload[:400]!r}"
    )
    report = json.loads(payload)
    if isinstance(report, str):
        report = json.loads(report)
    assert report.get("accepted") is True, (
        f"a checkpoint with the token Lambda issued to the handler was refused: {report!r}"
    )
    issued = report.get("issued_token") or ""
    assert issued and all(c.isalnum() or c in "+/=" for c in issued), (
        f"the accepted checkpoint returned a next token of {len(issued)} chars outside the pattern"
    )
    arn = resp.get("DurableExecutionArn")
    assert arn, f"invoke of a durable function returned no DurableExecutionArn: {sorted(resp)!r}"

    code, msg = _refusal(lambda: lam.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=MALFORMED_TOKEN))
    expected = (
        f"1 validation error detected: Value '{MALFORMED_TOKEN}' at 'checkpointToken' failed to "
        f"satisfy constraint: Member must satisfy regular expression pattern: {TOKEN_PATTERN}"
    )
    assert (code, msg) == ("ValidationException", expected), (
        f"a token outside {TOKEN_PATTERN} answered {code!r} {msg!r}"
    )

    code, msg = _refusal(lambda: lam.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken="ZHVyYWJsZXRva2Vu"))
    assert (code, msg) == ("InvalidParameterValueException", "Invalid checkpoint token"), (
        f"a well-formed token that was never issued answered {code!r} {msg!r}"
    )

    history = lam.get_durable_execution(DurableExecutionArn=arn)
    assert history["Status"] == "SUCCEEDED", (
        f"the execution the refused checkpoints named reads {history['Status']!r}, not SUCCEEDED"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
