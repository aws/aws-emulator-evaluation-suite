"""stream-runtime-exit-reports-exit-error-and-unhandled-complete."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stream-runtime-exit-reports-exit-error-and-unhandled-complete"
GROUP = "invoke-errors"
SERVICES = ["lambda"]

_EXIT_STATUS = 3

# Asked to, the handler ends the runtime process with a fixed status instead of returning.
_HANDLER = f'''
import os


def handler(event, context):
    if event.get("halt"):
        os._exit({_EXIT_STATUS})
    return {{"ticket": event["ticket"]}}
'''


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


def _reap_log_group(logs, name: str, *, reads: int = 15, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete ``name`` until it stays absent for about 30 s of reads.

    A log batch the runtime buffered can recreate the group several seconds after the delete.
    """
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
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


def _zip(source: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("halt.py", source)
    return out.getvalue()


def _role(ctx, iam, fn: str) -> str:
    """An execution role that may write only the function's own log group."""
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    name = ctx.unique_name("sim2real-srex-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    group = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup"], "Resource": group},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"{group}:*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="halt-logs", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="halt-logs"), "NoSuchEntity"))
    return arn


def _function(ctx, lam, logs, fn: str, role_arn: str) -> None:
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="halt.handler",
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=15, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # Lambda cannot assume a freshly created role until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _stream(lam, fn: str, event: dict) -> dict:
    """Status, request id and the ordered (kind, value) events of one streamed invoke."""
    resp = lam.invoke_with_response_stream(FunctionName=fn, Payload=json.dumps(event).encode())
    events = []
    for item in resp["EventStream"]:
        if "PayloadChunk" in item:
            events.append(("chunk", item["PayloadChunk"]["Payload"]))
        elif "InvokeComplete" in item:
            events.append(("complete", item["InvokeComplete"]))
    return {"status": resp["StatusCode"], "request_id": resp["ResponseMetadata"]["RequestId"],
            "events": events}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A handler whose process exits mid-invoke still answers InvokeWithResponseStream 200, streams
    a Runtime.ExitError object naming the request and exit status, and ends with ErrorCode Unhandled.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_InvokeWithResponseStream.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-srex-fn-")
    _function(ctx, lam, logs, fn, _role(ctx, ctx.client("iam"), fn))

    first = ctx.unique_name("t-")
    clean = _stream(lam, fn, {"ticket": first})
    assert [k for k, _ in clean["events"]] == ["chunk", "complete"], (
        f"a returning handler should stream one chunk then complete: {clean['events']!r}"
    )
    assert json.loads(clean["events"][0][1]) == {"ticket": first}, f"control chunk {clean['events'][0]!r}"
    assert "ErrorCode" not in clean["events"][1][1], f"control completion {clean['events'][1]!r}"

    halted = _stream(lam, fn, {"ticket": first, "halt": True})
    assert halted["status"] == 200, f"the exited invoke answered StatusCode {halted['status']!r}"
    kinds = [k for k, _ in halted["events"]]
    assert kinds == ["chunk", "complete"], f"the exited invoke streamed {kinds!r}"
    error = json.loads(halted["events"][0][1])
    rid = halted["request_id"]
    assert error == {
        "errorType": "Runtime.ExitError",
        "errorMessage": f"RequestId: {rid} Error: Runtime exited with error: exit status {_EXIT_STATUS}",
    }, f"the streamed error object was {error!r}"
    complete = halted["events"][1][1]
    assert complete.get("ErrorCode") == "Unhandled", f"the exited invoke completed with {complete!r}"

    second = ctx.unique_name("t-")
    again = _stream(lam, fn, {"ticket": second})
    assert json.loads(again["events"][0][1]) == {"ticket": second}, (
        f"after the exit a fresh environment should serve the next invoke; got {again['events']!r}"
    )
    assert "ErrorCode" not in again["events"][-1][1], f"the follow-up completed with {again['events'][-1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
