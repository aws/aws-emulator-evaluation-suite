"""parallel-invocations-each-write-one-start-end-report-in-one-stream."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-invocations-each-write-one-start-end-report-in-one-stream"
GROUP = "logs"
SERVICES = ["lambda", "logs"]

_MEMORY_MB = 192
_PARALLEL = 5

_SOURCE = """\
import time

def handler(event, context):
    time.sleep(1.5)
    return {"memory": int(context.memory_limit_in_mb)}
"""

_REPORT = re.compile(
    r"^REPORT RequestId: (?P<rid>\S+)\tDuration: (?P<dur>[0-9.]+) ms\t"
    r"Billed Duration: (?P<billed>\d+) ms\tMemory Size: (?P<mem>\d+) MB\t"
    r"Max Memory Used: (?P<used>\d+) MB"
)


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("worker.py", _SOURCE)
    return buf.getvalue()


def _role_for(ctx, iam, fn: str) -> str:
    """An execution role whose only grant is writing the function's own log group."""
    name = ctx.unique_name("sim2real-xsvc-par-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    target = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}"
    iam.put_role_policy(RoleName=name, PolicyName="own-group", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": [target, f"{target}:*"]}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="own-group"), "NoSuchEntity"))
    return arn


def _deploy(lam, fn: str, role_arn: str) -> None:
    """Create the function, retrying only while IAM has not yet made the new role assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="worker.handler",
                Code={"ZipFile": _bundle()}, MemorySize=_MEMORY_MB, Timeout=30,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or \
                    "cannot be assumed" not in err.get("Message", "") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _all_events(logs, group: str) -> list[dict]:
    try:
        return [e for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group) for e in page["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _text(e: dict) -> str:
    return e["message"].rstrip("\n")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Each of five parallel invocations writes exactly one START, END and REPORT line, all three in
    one log stream and in that order, and its REPORT names the function's configured memory size.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-par-")
    group = f"/aws/lambda/{fn}"
    role_arn = _role_for(ctx, ctx.client("iam"), fn)

    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    _deploy(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    def call(_n: int) -> str:
        resp = lam.invoke(FunctionName=fn, Payload=b"{}")
        body = json.loads(resp["Payload"].read())
        assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
            f"invoke answered {resp['StatusCode']!r} with error {resp.get('FunctionError')!r}"
        )
        assert body == {"memory": _MEMORY_MB}, (
            f"handler saw memory limit {body!r}, expected {_MEMORY_MB}"
        )
        return resp["ResponseMetadata"]["RequestId"]

    with ThreadPoolExecutor(max_workers=_PARALLEL) as pool:
        rids = list(pool.map(call, range(_PARALLEL)))
    assert len(set(rids)) == _PARALLEL, (
        f"{_PARALLEL} invocations returned {len(set(rids))} distinct request ids"
    )

    def complete(events: list[dict]) -> bool:
        reported = {m.group("rid") for m in (_REPORT.match(_text(e)) for e in events) if m}
        return set(rids) <= reported

    deadline = time.monotonic() + 150
    events = _all_events(logs, group)
    while not complete(events):
        assert time.monotonic() < deadline, (
            f"REPORT lines for all {_PARALLEL} requests did not reach {group} within 150 s; "
            f"{len(events)} events held"
        )
        time.sleep(3)
        events = _all_events(logs, group)

    reports = [(m, e) for m, e in ((_REPORT.match(_text(e)), e) for e in events) if m]
    assert {m.group("rid") for m, _ in reports} == set(rids), (
        f"REPORT lines name {len({m.group('rid') for m, _ in reports})} request ids; "
        f"expected exactly the {_PARALLEL} invoked"
    )
    for rid in rids:
        starts = [e for e in events if _text(e) == f"START RequestId: {rid} Version: $LATEST"]
        ends = [e for e in events if _text(e) == f"END RequestId: {rid}"]
        mine = [(m, e) for m, e in reports if m.group("rid") == rid]
        assert (len(starts), len(ends), len(mine)) == (1, 1, 1), (
            f"one request wrote {len(starts)} START, {len(ends)} END and {len(mine)} REPORT "
            "lines; expected exactly one of each"
        )
        report_match, report = mine[0]
        streams = {starts[0]["logStreamName"], ends[0]["logStreamName"], report["logStreamName"]}
        assert len(streams) == 1, (
            f"one request's START, END and REPORT lines are spread over {len(streams)} streams"
        )
        assert starts[0]["timestamp"] <= ends[0]["timestamp"] <= report["timestamp"], (
            f"timestamps START {starts[0]['timestamp']}, END {ends[0]['timestamp']}, "
            f"REPORT {report['timestamp']} are out of order"
        )
        assert int(report_match.group("mem")) == _MEMORY_MB, (
            f"REPORT names Memory Size {report_match.group('mem')} MB, configured {_MEMORY_MB}"
        )
        assert int(report_match.group("used")) <= _MEMORY_MB, (
            f"REPORT names Max Memory Used {report_match.group('used')} MB above {_MEMORY_MB} MB"
        )
        duration = float(report_match.group("dur"))
        assert int(report_match.group("billed")) >= int(duration), (
            f"Billed Duration {report_match.group('billed')} ms is below Duration {duration} ms"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
