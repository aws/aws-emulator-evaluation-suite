"""nodejs22-and-24-expose-process-usage-and-web-streams."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodejs22-and-24-expose-process-usage-and-web-streams"
GROUP = "nodejs-environment"
SERVICES = ["lambda"]

_RUNTIMES = ("nodejs22.x", "nodejs24.x")
# The refusals Lambda answers while a just-created execution role is not yet usable.
_ROLE_NOT_READY = re.compile(r"cannot be assumed by Lambda")
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_HANDLER_SOURCE = """\
export const handler = async (event) => {
  const upper = new TransformStream({
    transform(chunk, controller) { controller.enqueue(chunk.toUpperCase()); },
  });
  const source = new ReadableStream({
    start(controller) { controller.enqueue(event.text); controller.close(); },
  });
  const reader = source.pipeThrough(upper).getReader();
  let piped = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    piped += value;
  }
  const streamWeb = await import("node:stream/web");
  return {
    memoryUsage: typeof process.memoryUsage,
    rssPositive: process.memoryUsage().rss > 0,
    resourceUsage: typeof process.resourceUsage,
    ReadableStream: typeof ReadableStream,
    WritableStream: typeof WritableStream,
    TransformStream: typeof TransformStream,
    piped,
    streamWebHasReadableStream: Object.keys(streamWeb).includes("ReadableStream"),
  };
};
"""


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
                    budget_s: float = 30.0) -> None:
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
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _module_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.mjs", _HANDLER_SOURCE)
    return buf.getvalue()


def _bare_role(ctx, iam) -> str:
    """An execution role Lambda may assume, holding no permissions the handler needs."""
    name = ctx.unique_name("sim2real-nodeusage-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert arn.startswith(f"arn:aws:iam::{ctx.account}:role/"), f"role ARN has shape {arn!r}"
    return arn


def _create_function(ctx, lam, logs, runtime: str, role_arn: str) -> str:
    """Create a function, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-nodeusage-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    code = _module_zip()
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime=runtime, Role=role_arn, Handler="index.handler",
                Code={"ZipFile": code}, Timeout=15, MemorySize=256,
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException"
                    or not _ROLE_NOT_READY.search(err.get("Message", "")) or attempt == 7):
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    assert arn == f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{name}", (
        f"function ARN has shape {arn!r}")
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On nodejs22.x and nodejs24.x the handler sees process.memoryUsage/resourceUsage and the web
    stream globals, and a ReadableStream piped through an upper-casing TransformStream yields 'ABC'.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-nodejs.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _bare_role(ctx, iam)

    expected = {
        "memoryUsage": "function", "rssPositive": True, "resourceUsage": "function",
        "ReadableStream": "function", "WritableStream": "function",
        "TransformStream": "function", "piped": "ABC", "streamWebHasReadableStream": True,
    }
    for runtime in _RUNTIMES:
        name = _create_function(ctx, lam, logs, runtime, role_arn)
        conf = lam.get_function_configuration(FunctionName=name)
        assert conf["Runtime"] == runtime, f"function reports runtime {conf['Runtime']!r}"
        resp = lam.invoke(FunctionName=name, Payload=json.dumps({"text": "abc"}).encode())
        body = resp["Payload"].read().decode()
        assert resp["StatusCode"] == 200, f"{runtime}: Invoke StatusCode {resp['StatusCode']!r}"
        assert "FunctionError" not in resp, (
            f"{runtime}: handler failed with {resp.get('FunctionError')!r}: {body[:300]!r}")
        got = json.loads(body)
        assert got == expected, f"{runtime}: handler returned {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
