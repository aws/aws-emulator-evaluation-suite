"""stream-invoke-of-unimportable-handler-reports-import-error-until-fixed."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'stream-invoke-of-unimportable-handler-reports-import-error-until-fixed'
GROUP = 'response-stream'
SERVICES = ['lambda']

_MISSING = "absent_module"
_SOURCE = (
    "def handler(event, context):\n"
    "    return {'echo': event['token'][::-1]}\n"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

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
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise if not."""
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
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(interval_s)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _SOURCE)
    return buf.getvalue()


def _role(ctx, iam) -> str:
    """An execution role of this check's own, with basic logging only."""
    name = ctx.unique_name("sim2real-behav-imp-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.detach_role_policy(RoleName=n, PolicyArn=_BASIC), "NoSuchEntity"))
    return arn


def _settled(ctx, lam, name: str) -> None:
    """Poll until the function is Active and its last update is no longer in progress."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60)))
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf["State"] == "Active" and conf.get("LastUpdateStatus", "Successful") == "Successful":
            return
        assert conf["State"] in ("Pending", "Active"), (
            f"function became {conf['State']!r}: {conf.get('StateReason')!r}")
        assert conf.get("LastUpdateStatus") != "Failed", (
            f"update failed: {conf.get('LastUpdateStatusReason')!r}")
        assert time.monotonic() < deadline, f"function not settled at the deadline: {conf['State']!r}"
        time.sleep(2)


def _create_function(ctx, lam, name: str, role_arn: str, handler: str) -> None:
    """CreateFunction, retried only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler=handler,
                Code={"ZipFile": _zip()}, Timeout=10, MemorySize=128, Tags={"sim2real": CHECK})
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _stream(lam, name: str, token: str) -> dict:
    """One streaming invoke: its status, chunk bytes and completions."""
    resp = lam.invoke_with_response_stream(
        FunctionName=name, Payload=json.dumps({"token": token}).encode())
    data, complete = b"", []
    for event in resp["EventStream"]:
        if "PayloadChunk" in event:
            data += event["PayloadChunk"]["Payload"]
        elif "InvokeComplete" in event:
            complete.append(event["InvokeComplete"])
    return {"status": resp["StatusCode"], "data": data, "complete": complete}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """A handler whose module cannot be imported still answers InvokeWithResponseStream with 200, but
    streams the Runtime.ImportModuleError object and completes with ErrorCode Unhandled; pointing
    the handler at the shipped module makes the same call stream the result.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/python-handler.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-behav-imp-")
    role_arn = _role(ctx, ctx.client("iam"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    _create_function(ctx, lam, name, role_arn, f"{_MISSING}.handler")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _settled(ctx, lam, name)

    broken = _stream(lam, name, uuid.uuid4().hex)
    assert broken["status"] == 200, f"the status line stays 200, got {broken['status']!r}"
    assert len(broken["complete"]) == 1, f"expected one InvokeComplete, got {broken['complete']!r}"
    assert broken["complete"][0].get("ErrorCode") == "Unhandled", (
        f"InvokeComplete after an import failure: {broken['complete'][0]!r}")
    error = json.loads(broken["data"])
    expected = ("Runtime.ImportModuleError",
                f"Unable to import module '{_MISSING}': No module named '{_MISSING}'")
    assert (error.get("errorType"), error.get("errorMessage")) == expected, (
        f"streamed error object {error!r}, expected {expected!r}")

    lam.update_function_configuration(FunctionName=name, Handler="index.handler")
    _settled(ctx, lam, name)
    conf = lam.get_function_configuration(FunctionName=name)
    assert conf["Handler"] == "index.handler", f"handler read back {conf['Handler']!r}"

    token = uuid.uuid4().hex
    fixed = _stream(lam, name, token)
    assert fixed["status"] == 200, f"fixed handler answered {fixed['status']!r}"
    assert json.loads(fixed["data"]) == {"echo": token[::-1]}, f"fixed handler streamed {fixed['data']!r}"
    assert len(fixed["complete"]) == 1 and "ErrorCode" not in fixed["complete"][0], (
        f"fixed handler completion {fixed['complete']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
