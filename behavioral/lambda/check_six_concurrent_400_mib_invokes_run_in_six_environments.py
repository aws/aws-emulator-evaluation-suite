"""six-concurrent-400-mib-invokes-run-in-six-environments."""
from __future__ import annotations

import io
import json
import re
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "six-concurrent-400-mib-invokes-run-in-six-environments"
GROUP = "concurrency"
SERVICES = ["lambda"]

_SOURCE = """\
'use strict';
const crypto = require('crypto');
const ENVIRONMENT = crypto.randomUUID();
const CHUNK = 16 * 1024 * 1024;

exports.handler = async (event, context) => {
  const startedMs = Date.now();
  const held = [];
  for (let n = 0; n < event.mib / 16; n++) {
    const block = Buffer.allocUnsafeSlow(CHUNK);
    for (let off = 0; off < CHUNK; off += 4096) {
      block[off] = 1;
    }
    held.push(block);
  }
  await new Promise((resolve) => setTimeout(resolve, event.hold_ms));
  return {
    environment: ENVIRONMENT,
    log_stream: context.logStreamName,
    request_id: context.awsRequestId,
    memory_limit_mb: context.memoryLimitInMB,
    touched_mib: held.length * 16,
    started_ms: startedMs,
    ended_ms: Date.now(),
  };
};
"""

_CALLERS = 6
_MIB = 400
_HOLD_MS = 10_000
_LOG_STREAM = re.compile(r"^\d{4}/\d{2}/\d{2}/\[\$LATEST\][0-9a-f]{32}$")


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


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.js", source)
    return buf.getvalue()


def _execution_role(ctx, fn: str) -> str:
    """A role Lambda assumes, allowed to write only this function's log group."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sixenv-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    group = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}"
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": [group, f"{group}:*"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="own-logs", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="own-logs"), "NoSuchEntity"))
    return arn


def _until_active(lam, fn: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn)
        if cfg["State"] == "Failed":
            raise AssertionError(f"{fn} reached Failed: {cfg.get('StateReason')!r}")
        if cfg["State"] == "Active" and cfg.get("LastUpdateStatus") in (None, "Successful"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{fn} not Active within {budget_s}s: {cfg['State']!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Six simultaneous synchronous invokes of a 512 MB function that each hold 400 MiB for 10 s
    all succeed, run at once rather than queueing, and land in six distinct environments.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-concurrency.html
    """
    lam = ctx.client("lambda", config=Config(read_timeout=60, retries={"total_max_attempts": 1},
                                             max_pool_connections=_CALLERS))
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-sixenv-")
    role_arn = _execution_role(ctx, fn)

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="nodejs22.x", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": _package(_SOURCE)}, MemorySize=512, Timeout=30,
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A just-created role is not assumable until IAM propagates; nothing to poll for it.
            if "cannot be assumed" not in str(exc) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    request_ids: list[str] = []
    ctx.on_cleanup(lambda: _await_reports(logs, f"/aws/lambda/{fn}", request_ids))
    _until_active(lam, fn, max(30.0, min(180.0, (ctx.time_left() or 900.0) - 90)))

    gate = threading.Barrier(_CALLERS)
    payload = json.dumps({"mib": _MIB, "hold_ms": _HOLD_MS}).encode()

    def call(_index: int):
        gate.wait(timeout=30)
        resp = lam.invoke(FunctionName=fn, Payload=payload)
        request_ids.append(resp["ResponseMetadata"]["RequestId"])
        return resp, resp["Payload"].read()

    with ThreadPoolExecutor(max_workers=_CALLERS) as pool:
        results = list(pool.map(call, range(_CALLERS)))

    outs = []
    for resp, raw in results:
        assert resp["StatusCode"] == 200, f"an invoke returned StatusCode {resp['StatusCode']!r}"
        assert "FunctionError" not in resp, (
            f"an invoke raised {resp.get('FunctionError')!r}: {raw[:400]!r}")
        out = json.loads(raw)
        assert out["touched_mib"] == _MIB, f"an invoke touched {out['touched_mib']!r} MiB"
        assert out["request_id"] == resp["ResponseMetadata"]["RequestId"], (
            "the handler's awsRequestId differs from the Invoke response's request id")
        assert _LOG_STREAM.match(out["log_stream"]), (
            f"logStreamName {out['log_stream']!r} is not a dated $LATEST stream name")
        assert str(out["memory_limit_mb"]) == "512", (
            f"the handler saw memoryLimitInMB {out['memory_limit_mb']!r}, not the configured 512")
        outs.append(out)

    environments = {o["environment"] for o in outs}
    streams = {o["log_stream"] for o in outs}
    assert len(environments) == _CALLERS, (
        f"{_CALLERS} concurrent invokes ran in {len(environments)} environment(s)")
    assert len(streams) == _CALLERS, (
        f"{_CALLERS} concurrent invokes wrote {len(streams)} distinct log stream(s)")

    starts = [o["started_ms"] for o in outs]
    ends = [o["ended_ms"] for o in outs]
    # Every handler starts before the earliest one ends: none waited for another's hold.
    assert max(starts) < min(ends), (
        f"the last handler started {max(starts) - min(ends)} ms after the first one finished")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
