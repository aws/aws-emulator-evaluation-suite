"""async-event-invoke-of-35-second-handler-runs-it-once-to-completion."""

from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "async-event-invoke-of-35-second-handler-runs-it-once-to-completion"
GROUP = "async-invoke"
SERVICES = ["lambda"]

_HANDLER = """
import time


def handler(event, context):
    time.sleep(35)
    print("run-marker " + context.aws_request_id + " " + event["tag"])
    return {"done": event["tag"]}
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_UNASSUMABLE = "The role defined for the function cannot be assumed by Lambda."
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# Lambda retries a failed asynchronous run after one minute; holding past that interval shows
# a second run of the same request id if the first one had been counted as a failure.
_RETRY_HOLD_S = 65.0


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own ``not_found`` codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 5, interval_s: float = 2.0,
                    budget_s: float = 30.0) -> None:
    """Delete log group ``name`` until ``reads`` reads in a row find it absent; raise otherwise."""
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


def _role(ctx, fn: str) -> str:
    """An execution role whose inline policy writes only ``fn``'s log group."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-asyncrun-role-")
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}:*",
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="write-own-logs",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="write-own-logs"),
        "NoSuchEntity"))
    return arn


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("worker.py", _HANDLER)
    return buf.getvalue()


def _lines_for(logs, group: str, rid: str) -> list[str]:
    """Every message in ``group`` that names request ``rid``; none while the group is absent."""
    found: list[str] = []
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"{rid}"')
        for page in pages:
            found.extend(e["message"].rstrip("\n") for e in page["events"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return found


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An Event Invoke of a Timeout=60 function whose handler sleeps 35 s runs it exactly once to
    completion: one START, one marker and one REPORT for the request id, a REPORT Duration above
    35000 ms, no "Task timed out" line, and no second run past the one-minute retry interval.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-error-handling.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-asyncrun-fn-")
    group = f"/aws/lambda/{fn}"
    role = _role(ctx, fn)

    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.12", Handler="worker.handler",
                                Role=role, Code={"ZipFile": _package()}, MemorySize=128,
                                Timeout=60, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"].get("Message") != _UNASSUMABLE or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + max(30.0, min(120.0, (ctx.time_left() or 400) - 240))
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn)
        assert cfg["State"] != "Failed", f"{fn} became Failed: {cfg.get('StateReason')!r}"
        if cfg["State"] == "Active":
            break
        assert time.monotonic() < deadline, f"{fn} still {cfg['State']!r}, never Active"
        time.sleep(1)
    assert cfg["Timeout"] == 60, f"function reads back Timeout {cfg['Timeout']!r}, expected 60"

    tag = ctx.unique_name("t-")
    resp = lam.invoke(FunctionName=fn, InvocationType="Event",
                      Payload=json.dumps({"tag": tag}).encode())
    assert resp["StatusCode"] == 202, f"Event Invoke StatusCode {resp['StatusCode']!r}, expected 202"
    rid = resp["ResponseMetadata"]["RequestId"]
    assert _UUID.fullmatch(rid), f"Event Invoke request id {rid!r} is not a UUID"

    deadline = time.monotonic() + max(60.0, (ctx.time_left() or 400) - _RETRY_HOLD_S - 60)
    while True:
        lines = _lines_for(logs, group, rid)
        if any(ln.startswith(f"REPORT RequestId: {rid}\t") for ln in lines):
            break
        assert time.monotonic() < deadline, f"no REPORT for request {rid} reached {group}: {lines!r}"
        time.sleep(2)

    # Keep reading through the retry interval so a second run of the request id is seen.
    hold_until = time.monotonic() + _RETRY_HOLD_S
    while True:
        lines = _lines_for(logs, group, rid)
        if time.monotonic() >= hold_until:
            break
        time.sleep(2)

    starts = [ln for ln in lines if ln.startswith(f"START RequestId: {rid} ")]
    reports = [ln for ln in lines if ln.startswith(f"REPORT RequestId: {rid}\t")]
    markers = [ln for ln in lines if ln == f"run-marker {rid} {tag}"]
    timed_out = [ln for ln in lines if "Task timed out" in ln]
    assert (len(starts), len(markers), len(reports)) == (1, 1, 1), (
        f"expected one START, marker and REPORT for {rid}, got {len(starts)}, {len(markers)}, "
        f"{len(reports)}: {lines!r}")
    assert timed_out == [], f"the run logged a timeout: {timed_out!r}"
    fields = dict(f.split(": ", 1) for f in reports[0].split("\t")[1:] if ": " in f)
    duration_ms = float(fields["Duration"].removesuffix(" ms"))
    assert duration_ms > 35000.0, f"REPORT Duration {fields['Duration']!r} is under the 35 s sleep"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
