"""response-stream-invoke-request-at-six-mib-streamed-one-byte-over-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-stream-invoke-request-at-six-mib-streamed-one-byte-over-rejected"
GROUP = "payload-limits"
SERVICES = ["lambda"]

_LIMIT = 6 * 1024 * 1024

_HANDLER = '''
def measure(event, context):
    body = event if isinstance(event, str) else ""
    return {"chars": len(body), "alphabet": sorted(set(body))}
'''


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


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    answer.pop("Payload", None)
    raise AssertionError(f"the invoke was expected to be refused but succeeded: {answer!r}")


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-strm6m-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy),
                             "NoSuchEntity"))
    return arn


def _create(lam, fn: str, role_arn: str) -> None:
    """Create the function, retrying only while its new role is not yet assumable."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("sizer.py", _HANDLER)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="sizer.measure",
                Code={"ZipFile": buf.getvalue()}, Timeout=30, MemorySize=512,
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "role" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data",
                "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """InvokeWithResponseStream with a 6 MiB request streams the handler's answer over the whole
    body to completion, and the same request one byte longer is refused before any stream opens.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-strm6m-")

    role_arn = _role(ctx, iam)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    # A JSON string: two quote bytes around the body, so the request is the full limit.
    at_limit = b'"' + b"k" * (_LIMIT - 2) + b'"'
    answer = lam.invoke_with_response_stream(FunctionName=fn, Payload=at_limit)
    assert answer["StatusCode"] == 200, f"the at-limit stream returned {answer['StatusCode']!r}"
    chunks, completions = [], []
    for event in answer["EventStream"]:
        if "PayloadChunk" in event:
            chunks.append(event["PayloadChunk"]["Payload"])
        elif "InvokeComplete" in event:
            completions.append(event["InvokeComplete"])
    assert len(completions) == 1, f"expected one InvokeComplete event, got {completions!r}"
    assert not completions[0].get("ErrorCode"), (
        f"the stream must complete without an error; InvokeComplete was {completions[0]!r}"
    )
    seen = json.loads(b"".join(chunks))
    assert seen == {"chars": _LIMIT - 2, "alphabet": ["k"]}, (
        f"the handler must receive the {_LIMIT - 2}-character body intact; it streamed {seen!r}"
    )

    over = b'"' + b"k" * (_LIMIT - 1) + b'"'
    got = _refusal(lambda: lam.invoke_with_response_stream(FunctionName=fn, Payload=over))
    assert got == ("RequestEntityTooLargeException",
                   f"{len(over)} byte payload is too large for the RequestResponse invocation "
                   f"type (limit {_LIMIT} bytes)"), (
        f"a {len(over)}-byte streamed-invoke payload answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
