"""stream-self-invocation-chain-stopped-by-recursion-guardrail-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stream-self-invocation-chain-stopped-by-recursion-guardrail-rejected"
GROUP = "overly-permissive"
SERVICES = ["lambda"]

# Deeper than the documented "approximately 16" invocations, so Terminate always stops the chain
# before the handler's own limit does.
_DEPTH_LIMIT = 22

# Each level calls InvokeWithResponseStream on its own function and drains the event stream; a
# refused call is reported upward as its error code and message.
_SOURCE = """\
import json

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

_CLIENT = boto3.client(
    "lambda", config=Config(retries={"max_attempts": 0}, read_timeout=200, connect_timeout=10)
)


def _drain(resp):
    payload = b""
    failure = None
    for event in resp["EventStream"]:
        if "PayloadChunk" in event:
            payload += event["PayloadChunk"]["Payload"]
        elif "InvokeComplete" in event:
            failure = event["InvokeComplete"].get("ErrorCode")
    return payload, failure


def handler(event, context):
    level = int(event["level"])
    limit = int(event["limit"])
    if level >= limit:
        return {"deepest": level, "halt": "limit", "code": "", "message": ""}
    try:
        resp = _CLIENT.invoke_with_response_stream(
            FunctionName=context.function_name,
            Payload=json.dumps({"level": level + 1, "limit": limit}).encode(),
        )
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return {
            "deepest": level,
            "halt": "refused",
            "code": err.get("Code", ""),
            "message": err.get("Message", ""),
        }
    payload, failure = _drain(resp)
    if failure:
        return {"deepest": level, "halt": "child-error", "code": failure, "message": payload.decode()[:300]}
    return json.loads(payload)
"""


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("chain.py", source)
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


def _make_role(ctx, iam, fn_arn: str) -> str:
    """Execution role whose only grant is invoking the one function it serves."""
    name = ctx.unique_name("sim2real-behav-streamloop-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="invoke-self", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke-self"),
            "NoSuchEntity",
        )
    )
    return arn


def _create_function(ctx, lam, name: str, role_arn: str) -> None:
    """CreateFunction, retried only while Lambda cannot yet assume the new role."""
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="chain.handler",
                Code={"ZipFile": _zip(_SOURCE)},
                Timeout=240,
                MemorySize=256,
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))


def _wait_active(lam, name: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    state = None
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        state = cfg.get("State")
        if state == "Active":
            return
        assert state != "Failed", f"function entered Failed: {cfg.get('StateReason')!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"function not Active within {budget_s:.0f}s, last State={state!r}")
        time.sleep(2)


def _set_loop_policy(lam, name: str, value: str) -> None:
    lam.put_function_recursion_config(FunctionName=name, RecursiveLoop=value)
    read = lam.get_function_recursion_config(FunctionName=name).get("RecursiveLoop")
    assert read == value, f"GetFunctionRecursionConfig read {read!r} after setting {value!r}"


def _start_chain(lam, name: str) -> dict:
    """Run one chain from the top through InvokeWithResponseStream and return its report."""
    resp = lam.invoke_with_response_stream(
        FunctionName=name,
        Payload=json.dumps({"level": 1, "limit": _DEPTH_LIMIT}).encode(),
    )
    payload = b""
    failure = None
    for event in resp["EventStream"]:
        if "PayloadChunk" in event:
            payload += event["PayloadChunk"]["Payload"]
        elif "InvokeComplete" in event:
            failure = event["InvokeComplete"].get("ErrorCode")
    assert failure is None, f"the top-level invocation failed with {failure!r}: {payload[:300]!r}"
    report = json.loads(payload)
    for key in ("deepest", "halt", "code", "message"):
        assert key in report, f"chain report lacks {key!r}: {report!r}"
    return report


def _chain_once_settled(lam, name: str, settled) -> dict:
    """Rerun the chain until ``settled(report)`` holds, since a recursion setting reaches every
    invocation only eventually; returns the last report so the caller asserts on it."""
    report = _start_chain(lam, name)
    for pause in (2, 4, 8, 16):
        if settled(report):
            break
        time.sleep(pause)
        report = _start_chain(lam, name)
    return report


def _ran_to_limit(report: dict) -> bool:
    return report["halt"] == "limit"


def _was_refused(report: dict) -> bool:
    return report["halt"] == "refused"


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """With RecursiveLoop=Terminate, a function calling itself through InvokeWithResponseStream is
    refused with RecursiveInvocationException and its message; with Allow the same chain completes.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-recursion.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_InvokeWithResponseStream.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    account = ctx.client("sts").get_caller_identity()["Account"]

    name = ctx.unique_name("sim2real-behav-streamloop-")
    fn_arn = f"arn:aws:lambda:{ctx.region}:{account}:function:{name}"
    # The role grants no CloudWatch Logs actions, so the function never creates a log group.
    role_arn = _make_role(ctx, iam, fn_arn)
    _create_function(ctx, lam, name, role_arn)
    _wait_active(lam, name, max(30.0, min(180.0, _time_left(ctx) - 200.0)))

    # Positive control: with the guardrail off the chain reaches the handler's own limit.
    _set_loop_policy(lam, name, "Allow")
    allowed = _chain_once_settled(lam, name, _ran_to_limit)
    assert (allowed["halt"], allowed["deepest"]) == ("limit", _DEPTH_LIMIT), (
        f"with RecursiveLoop=Allow the chain must stop at its own limit {_DEPTH_LIMIT}; "
        f"it reported {allowed!r}"
    )

    _set_loop_policy(lam, name, "Terminate")
    stopped = _chain_once_settled(lam, name, _was_refused)
    assert (stopped["halt"], stopped["code"], stopped["message"]) == (
        "refused",
        "RecursiveInvocationException",
        "The invocation request exceeded maximum recursion depth.",
    ), f"with RecursiveLoop=Terminate the self-invocation must be refused; got {stopped!r}"
    assert 8 <= stopped["deepest"] < _DEPTH_LIMIT, (
        f"the refusal came at depth {stopped['deepest']}, outside the band around the documented "
        f"approximately 16 invocations (limit {_DEPTH_LIMIT})"
    )

    # Restoring Allow lifts the refusal for the identical chain.
    _set_loop_policy(lam, name, "Allow")
    again = _chain_once_settled(lam, name, _ran_to_limit)
    assert (again["halt"], again["deepest"]) == ("limit", _DEPTH_LIMIT), (
        f"after restoring RecursiveLoop=Allow the chain must reach {_DEPTH_LIMIT} again; got {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
