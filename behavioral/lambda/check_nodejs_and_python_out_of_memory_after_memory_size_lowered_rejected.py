"""nodejs-and-python-out-of-memory-after-memory-size-lowered-rejected."""
from __future__ import annotations

import base64
import io
import json
import re
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodejs-and-python-out-of-memory-after-memory-size-lowered-rejected"
GROUP = "memory"
SERVICES = ["lambda"]

_NODE_SOURCE = """\
'use strict';
const CHUNK = 16 * 1024 * 1024;
const PAGE = 4096;

exports.handler = async (event, context) => {
  const held = [];
  for (let n = 0; n < event.mib / 16; n++) {
    const block = Buffer.allocUnsafeSlow(CHUNK);
    for (let off = 0; off < CHUNK; off += PAGE) {
      block[off] = 1;
    }
    held.push(block);
  }
  return { touched_mib: held.length * 16, limit_mb: Number(context.memoryLimitInMB) };
};
"""

_PYTHON_SOURCE = """\
CHUNK = 16 * 1024 * 1024
PAGE = 4096


def handler(event, context):
    held = []
    for _ in range(event["mib"] // 16):
        block = bytearray(CHUNK)
        for off in range(0, CHUNK, PAGE):
            block[off] = 1
        held.append(block)
    return {"touched_mib": len(held) * 16, "limit_mb": int(context.memory_limit_in_mb)}
"""

_FUNCTIONS = (
    ("nodejs22.x", "index.js", _NODE_SOURCE),
    ("python3.12", "index.py", _PYTHON_SOURCE),
)

_LARGE_MIB = 1536
_SMALL_MIB = 512
_ROOMY_MB = 2048
_TIGHT_MB = 1024


def _teardown(undo, *gone_codes):
    """Cleanup that runs ``undo()``; only the listed not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _reap_log_group(logs, name, *, clean_reads=3, pause_s=2.0, budget_s=150.0):
    """Delete ``name`` until it reads absent ``clean_reads`` times in a row; raise past budget."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < clean_reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < clean_reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(pause_s)


def _await_reports(logs, group: str, request_ids: list, budget_s: float = 120.0) -> None:
    """Wait until each request's REPORT line is in ``group``, so no buffered write lands later."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = set()
        try:
            for page in logs.get_paginator("filter_log_events").paginate(
                    logGroupName=group, filterPattern='"REPORT RequestId"'):
                for event in page["events"]:
                    text = event["message"]
                    seen.update(r for r in request_ids if f"REPORT RequestId: {r}" in text)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if seen >= set(request_ids):
            return
        if time.monotonic() > deadline:
            missing = len(set(request_ids) - seen)
            raise AssertionError(f"{missing} REPORT line(s) never reached {group!r}")
        time.sleep(2.0)


def _package(filename: str, source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(filename, source)
    return buf.getvalue()


def _execution_role(ctx, stem: str) -> str:
    """A role Lambda assumes, allowed to write only its own functions' log groups."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-memcap-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    groups = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{stem}*"
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": [groups, f"{groups}:*"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="own-logs", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="own-logs"), "NoSuchEntity"))
    return arn


def _until_settled(lam, fn: str, budget_s: float) -> dict:
    """Poll until the function is Active with no update in flight; raise on Failed."""
    deadline = time.monotonic() + budget_s
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn)
        if cfg["State"] == "Failed" or cfg.get("LastUpdateStatus") == "Failed":
            raise AssertionError(f"{fn} failed: {cfg.get('StateReason')!r} "
                                 f"{cfg.get('LastUpdateStatusReason')!r}")
        if cfg["State"] == "Active" and cfg.get("LastUpdateStatus") in (None, "Successful"):
            return cfg
        if time.monotonic() > deadline:
            raise AssertionError(f"{fn} did not settle within {budget_s}s: {cfg['State']!r} "
                                 f"{cfg.get('LastUpdateStatus')!r}")
        time.sleep(1.0)


def _budget(ctx) -> float:
    return max(30.0, min(180.0, (ctx.time_left() or 900.0) - 90))


def _invoke(lam, fn: str, mib: int, request_ids: list):
    """Synchronous invoke with the log tail: (response, body, REPORT line, request id)."""
    resp = lam.invoke(FunctionName=fn, LogType="Tail", Payload=json.dumps({"mib": mib}).encode())
    rid = resp["ResponseMetadata"]["RequestId"]
    request_ids.append(rid)
    body = json.loads(resp["Payload"].read())
    tail = base64.b64decode(resp.get("LogResult") or b"").decode("utf-8", "replace")
    reports = [ln for ln in tail.splitlines() if ln.startswith(f"REPORT RequestId: {rid}")]
    assert len(reports) == 1, f"{fn}: expected one REPORT line for the request in {tail[-600:]!r}"
    return resp, body, reports[0], rid


def _report_field(report: str, label: str) -> str:
    fields = dict(part.split(": ", 1) for part in report.split("\t") if ": " in part)
    assert label in fields, f"REPORT line has no {label!r} field: {report!r}"
    return fields[label]


def _assert_fits(lam, fn: str, runtime: str, mib: int, memory_mb: int,
                 request_ids: list) -> None:
    resp, body, report, _ = _invoke(lam, fn, mib, request_ids)
    assert resp["StatusCode"] == 200, f"{runtime} {mib} MiB/{memory_mb} MB: {resp['StatusCode']!r}"
    assert "FunctionError" not in resp, (
        f"{runtime}: {mib} MiB at {memory_mb} MB raised {resp.get('FunctionError')!r}: {body!r}")
    assert body == {"touched_mib": mib, "limit_mb": memory_mb}, (
        f"{runtime}: {mib} MiB at {memory_mb} MB returned {body!r}")
    assert _report_field(report, "Memory Size") == f"{memory_mb} MB", f"{runtime}: {report!r}"
    used = _report_field(report, "Max Memory Used")
    match = re.fullmatch(r"(\d+) MB", used)
    assert match and mib <= int(match.group(1)) <= memory_mb, (
        f"{runtime}: Max Memory Used {used!r} is not between {mib} and {memory_mb} MB")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A 1536 MiB touched allocation completes at MemorySize 2048 on nodejs22.x and python3.12;
    lowered to 1024 the same request fails Unhandled with Runtime.OutOfMemory, while 512 MiB fits.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-memory.html
    """
    lam = ctx.client("lambda", config=Config(read_timeout=120, retries={"total_max_attempts": 1}))
    logs = ctx.client("logs")
    stem = ctx.unique_name("sim2real-memcap-")
    role_arn = _execution_role(ctx, stem)

    for runtime, filename, source in _FUNCTIONS:
        fn = f"{stem}-{runtime.replace('.', '')}"
        ctx.on_cleanup(lambda fn=fn: _reap_log_group(logs, f"/aws/lambda/{fn}"))
        for attempt in range(10):
            try:
                lam.create_function(
                    FunctionName=fn, Runtime=runtime, Handler="index.handler", Role=role_arn,
                    Code={"ZipFile": _package(filename, source)}, MemorySize=_ROOMY_MB,
                    Timeout=60, Tags={"sim2real": CHECK})
                break
            except ClientError as exc:
                # A just-created role is not assumable until IAM propagates; nothing to poll for it.
                if "cannot be assumed" not in str(exc) or attempt == 9:
                    raise
                time.sleep(min(2 ** attempt, 10))
        ctx.on_cleanup(_teardown(lambda fn=fn: lam.delete_function(FunctionName=fn),
                                 "ResourceNotFoundException"))
        request_ids: list[str] = []
        ctx.on_cleanup(lambda fn=fn, ids=request_ids: _await_reports(
            logs, f"/aws/lambda/{fn}", ids))
        _until_settled(lam, fn, _budget(ctx))

        _assert_fits(lam, fn, runtime, _LARGE_MIB, _ROOMY_MB, request_ids)

        lam.update_function_configuration(FunctionName=fn, MemorySize=_TIGHT_MB)
        cfg = _until_settled(lam, fn, _budget(ctx))
        assert cfg["MemorySize"] == _TIGHT_MB, f"{runtime}: MemorySize read back {cfg['MemorySize']!r}"

        resp, body, report, rid = _invoke(lam, fn, _LARGE_MIB, request_ids)
        assert resp["StatusCode"] == 200, f"{runtime}: OOM invoke StatusCode {resp['StatusCode']!r}"
        assert resp.get("FunctionError") == "Unhandled", (
            f"{runtime}: {_LARGE_MIB} MiB at {_TIGHT_MB} MB gave FunctionError "
            f"{resp.get('FunctionError')!r}: {body!r}")
        assert body.get("errorType") == "Runtime.OutOfMemory", (
            f"{runtime}: out-of-memory body {body!r}")
        message = body.get("errorMessage", "")
        assert rid in message and "signal: killed" in message, (
            f"{runtime}: errorMessage {message!r} lacks the request id or the kill signal")
        assert _report_field(report, "Status") == "error", f"{runtime}: {report!r}"
        assert _report_field(report, "Error Type") == "Runtime.OutOfMemory", f"{runtime}: {report!r}"

        _assert_fits(lam, fn, runtime, _SMALL_MIB, _TIGHT_MB, request_ids)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
