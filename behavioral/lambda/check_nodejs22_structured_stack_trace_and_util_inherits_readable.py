"""nodejs22-structured-stack-trace-and-util-inherits-readable."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodejs22-structured-stack-trace-and-util-inherits-readable"
GROUP = "nodejs-environment"
SERVICES = ["lambda"]

_SOURCE = """\
'use strict';
const util = require('util');
const { Readable } = require('stream');

function Feed(chunks) {
  Readable.call(this);
  this._pending = chunks.slice();
}
util.inherits(Feed, Readable);
Feed.prototype._read = function () {
  this.push(this._pending.length ? this._pending.shift() : null);
};

function collectSites() {
  const saved = Error.prepareStackTrace;
  Error.prepareStackTrace = (err, sites) => sites;
  const sites = new Error('where').stack;
  Error.prepareStackTrace = saved;
  return sites;
}

exports.handler = async (event) => {
  const sites = collectSites();
  const top = sites[0];
  const feed = new Feed(event.chunks);
  const parts = [];
  for await (const part of feed) {
    parts.push(part.toString('utf8'));
  }
  return {
    stack_is_array: Array.isArray(sites),
    get_file_name_type: typeof top.getFileName,
    file_name: top.getFileName(),
    line_number_type: typeof top.getLineNumber(),
    line_number: top.getLineNumber(),
    function_name: top.getFunctionName(),
    task_root: process.env.LAMBDA_TASK_ROOT,
    super_is_readable: Feed.super_ === Readable,
    prototype_parent_is_readable: Object.getPrototypeOf(Feed.prototype) === Readable.prototype,
    instance_of_readable: feed instanceof Readable,
    streamed: parts.join(''),
  };
};
"""

#: The 1-based source line holding the Error whose structured stack the handler returns.
_ERROR_LINE = 1 + next(i for i, ln in enumerate(_SOURCE.splitlines()) if "new Error(" in ln)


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
    name = ctx.unique_name("sim2real-stacksite-role-")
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
    """On nodejs22.x a prepareStackTrace hook returns V8 call sites naming /var/task/index.js and
    the throwing line, and util.inherits makes a working Readable subclass with super_ set.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/nodejs-handler.html
    """
    lam = ctx.client("lambda", config=Config(read_timeout=60, retries={"total_max_attempts": 1}))
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-stacksite-")
    role_arn = _execution_role(ctx, fn)

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="nodejs22.x", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": _package(_SOURCE)}, MemorySize=256, Timeout=20,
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
    _until_active(lam, fn, max(30.0, min(180.0, (ctx.time_left() or 900.0) - 60)))

    chunks = ["alpha-", uuid.uuid4().hex, "-omega"]
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"chunks": chunks}).encode())
    request_ids.append(resp["ResponseMetadata"]["RequestId"])
    raw = resp["Payload"].read()
    assert resp["StatusCode"] == 200, f"StatusCode {resp['StatusCode']!r}"
    assert "FunctionError" not in resp, f"FunctionError {resp.get('FunctionError')!r}: {raw[:400]!r}"
    out = json.loads(raw)

    assert out["stack_is_array"] is True, f"Error.stack was not the call-site array: {out!r}"
    assert out["get_file_name_type"] == "function", (
        f"typeof stack[0].getFileName was {out['get_file_name_type']!r}")
    assert out["task_root"] == "/var/task", f"LAMBDA_TASK_ROOT was {out['task_root']!r}"
    assert out["file_name"] == f"{out['task_root']}/index.js", (
        f"stack[0].getFileName() was {out['file_name']!r}, expected the handler file in the task root")
    assert out["line_number_type"] == "number", (
        f"typeof getLineNumber() was {out['line_number_type']!r}")
    assert out["line_number"] == _ERROR_LINE, (
        f"getLineNumber() was {out['line_number']!r}, expected {_ERROR_LINE} (the new Error line)")
    assert out["function_name"] == "collectSites", (
        f"getFunctionName() was {out['function_name']!r}, expected 'collectSites'")
    assert (out["super_is_readable"], out["prototype_parent_is_readable"],
            out["instance_of_readable"]) == (True, True, True), (
        f"util.inherits result: super_ {out['super_is_readable']!r}, prototype parent "
        f"{out['prototype_parent_is_readable']!r}, instanceof {out['instance_of_readable']!r}")
    assert out["streamed"] == "".join(chunks), (
        f"the subclass streamed {out['streamed']!r}, expected {''.join(chunks)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
