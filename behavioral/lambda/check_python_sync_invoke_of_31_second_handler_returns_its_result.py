"""python-sync-invoke-of-31-second-handler-returns-its-result."""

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

CHECK = "python-sync-invoke-of-31-second-handler-returns-its-result"
GROUP = "invoke-duration"
SERVICES = ["lambda"]

_HANDLER = """
import json
import time


def handler(event, context):
    first = context.get_remaining_time_in_millis()
    time.sleep(31)
    after = context.get_remaining_time_in_millis()
    print("remaining-ms " + json.dumps({"first": first, "after": after}))
    return "ok"
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_UNASSUMABLE = "The role defined for the function cannot be assumed by Lambda."
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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
    role = ctx.unique_name("sim2real-longsync-role-")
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


def _stored_lines(logs, group: str, rid: str) -> list[str]:
    """Messages in ``group`` that name request ``rid``; none while the group is absent."""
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


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    return buf.getvalue()


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A synchronous Invoke of a Timeout=120 python3.12 function that sleeps 31 s returns 200 and
    "ok" once the handler finishes: its first remaining-time reading is positive and within the
    configured Timeout, and both its own countdown and the REPORT Duration cover the 31 s.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-sync.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/python-context.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    # One attempt only, with a read timeout past the function timeout: a resent Invoke would run
    # the handler twice.
    waiting = ctx.client("lambda", config=Config(read_timeout=150, connect_timeout=20,
                                                 retries={"total_max_attempts": 1}))
    fn = ctx.unique_name("sim2real-longsync-fn-")
    role = _role(ctx, fn)

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.12", Handler="app.handler",
                                Role=role, Code={"ZipFile": _package()}, MemorySize=128,
                                Timeout=120, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"].get("Message") != _UNASSUMABLE or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + max(30.0, min(120.0, (ctx.time_left() or 300) - 180))
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn)
        assert cfg["State"] != "Failed", f"{fn} became Failed: {cfg.get('StateReason')!r}"
        if cfg["State"] == "Active":
            break
        assert time.monotonic() < deadline, f"{fn} still {cfg['State']!r}, never Active"
        time.sleep(1)
    assert cfg["Timeout"] == 120, f"function reads back Timeout {cfg['Timeout']!r}, expected 120"

    resp = waiting.invoke(FunctionName=fn, InvocationType="RequestResponse", LogType="Tail",
                          Payload=b"{}")
    raw = resp["Payload"].read()
    assert resp["StatusCode"] == 200, f"StatusCode {resp['StatusCode']!r}, expected 200"
    assert "FunctionError" not in resp, (
        f"FunctionError {resp.get('FunctionError')!r}, payload {raw[:400]!r}")
    assert json.loads(raw) == "ok", f"payload {raw!r}, expected the JSON string \"ok\""

    tail = base64.b64decode(resp["LogResult"]).decode()
    marked = [ln for ln in tail.splitlines() if ln.startswith("remaining-ms ")]
    assert len(marked) == 1, f"expected one remaining-ms line in the log tail, got {tail!r}"
    readings = json.loads(marked[0][len("remaining-ms "):])
    assert 0 < readings["first"] <= cfg["Timeout"] * 1000, (
        f"first remaining-time reading {readings['first']!r} ms not within the "
        f"{cfg['Timeout']!r} s Timeout")
    # The countdown spans the sleep; 1 ms covers the two readings' rounding.
    assert readings["first"] - readings["after"] >= 31000 - 1, (
        f"remaining time fell only {readings['first'] - readings['after']!r} ms over a 31 s sleep")
    report = next((ln for ln in tail.splitlines() if ln.startswith("REPORT RequestId: ")), None)
    assert report is not None, f"no REPORT line in the log tail: {tail!r}"
    fields = dict(f.split(": ", 1) for f in report.split("\t")[1:] if ": " in f)
    duration_ms = float(fields["Duration"].removesuffix(" ms"))
    assert duration_ms >= 31000.0, f"REPORT Duration {fields['Duration']!r} is under the 31 s sleep"

    # The function's log group holds the same REPORT for the request id as the log tail.
    rid = resp["ResponseMetadata"]["RequestId"]
    assert _UUID.fullmatch(rid), f"Invoke request id {rid!r} is not a UUID"
    group = f"/aws/lambda/{fn}"
    deadline = time.monotonic() + max(20.0, min(120.0, (ctx.time_left() or 300) - 60))
    while True:
        stored = _stored_lines(logs, group, rid)
        if any(ln.startswith(f"REPORT RequestId: {rid}\t") for ln in stored):
            break
        assert time.monotonic() < deadline, f"no REPORT for request {rid} reached {group}"
        time.sleep(2)
    reports = [ln for ln in stored if ln.startswith(f"REPORT RequestId: {rid}\t")]
    assert reports == [report], f"the log group's REPORT {reports!r} differs from the tail's"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
