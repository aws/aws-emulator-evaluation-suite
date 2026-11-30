"""precreated-function-group-keeps-its-retention-and-drops-events-older-than-it."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "precreated-function-group-keeps-its-retention-and-drops-events-older-than-it"
GROUP = "retention"
SERVICES = ["lambda", "logs"]

_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_HANDLER = (
    "def handler(event, context):\n"
    "    print('visit ' + event['visit'])\n"
    "    return event['visit']\n"
)
_HOUR_MS = 3600 * 1000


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
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _the_group(logs, name: str) -> dict:
    pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name)
    found = [g for page in pages for g in page["logGroups"] if g["logGroupName"] == name]
    assert len(found) == 1, f"expected exactly one group named {name!r}, found {len(found)}"
    return found[0]


def _poll_group(logs, group: str, needle: str, *, budget_s: float = 150.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        pages = logs.get_paginator("filter_log_events").paginate(logGroupName=group)
        if any(needle in e["message"] for page in pages for e in page["events"]):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{needle!r} never reached {group!r} in {budget_s}s")
        time.sleep(3)


def _stream_messages(logs, group: str, stream: str) -> list[str]:
    resp = logs.get_log_events(logGroupName=group, logStreamName=stream, startFromHead=True)
    return [e["message"] for e in resp["events"]]


def _build_function(lam, name: str, role_arn: str) -> None:
    """Create the function, retrying while the new execution role is not assumable yet."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _bundle()}, Timeout=10, Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))  # IAM gives no signal that the role is usable


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """A /aws/lambda/<name> group created before the function is the one its invokes write to,
    keeping its 1-day retention, and that retention expires an event older than a day on ingest.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    fn = ctx.unique_name("sim2real-xsvc-rt-")
    group = f"/aws/lambda/{fn}"

    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    logs.put_retention_policy(logGroupName=group, retentionInDays=1)
    before = _the_group(logs, group)
    assert before.get("retentionInDays") == 1, (
        f"retention after put_retention_policy is {before.get('retentionInDays')!r}"
    )

    role = ctx.unique_name("sim2real-xsvc-rt-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_BASIC_POLICY), "NoSuchEntity"))

    _build_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    visit = ctx.unique_name("v-")
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"visit": visit}))
    assert "FunctionError" not in resp, f"invoke raised {resp.get('FunctionError')!r}"
    _poll_group(logs, group, f"visit {visit}")

    after = _the_group(logs, group)
    assert after["creationTime"] == before["creationTime"], (
        f"the group was recreated: creationTime {before['creationTime']!r} -> "
        f"{after['creationTime']!r}"
    )
    assert after.get("retentionInDays") == 1, (
        f"the function's writes changed retention to {after.get('retentionInDays')!r}"
    )

    stream = ctx.unique_name("sim2real-probe-")
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    now_ms = int(time.time() * 1000)
    stale, fresh = ctx.unique_name("stale-"), ctx.unique_name("fresh-")

    old = logs.put_log_events(logGroupName=group, logStreamName=stream,
                              logEvents=[{"timestamp": now_ms - 36 * _HOUR_MS, "message": stale}])
    # The end index is exclusive: 1 covers the batch's only event, at index 0.
    assert old.get("rejectedLogEventsInfo") == {"expiredLogEventEndIndex": 1}, (
        f"a 36-hour-old event under 1-day retention was reported as "
        f"{old.get('rejectedLogEventsInfo')!r}"
    )
    new = logs.put_log_events(logGroupName=group, logStreamName=stream,
                              logEvents=[{"timestamp": now_ms - _HOUR_MS, "message": fresh}])
    assert "rejectedLogEventsInfo" not in new, (
        f"a 1-hour-old event was reported rejected: {new['rejectedLogEventsInfo']!r}"
    )

    deadline = time.monotonic() + 60
    while fresh not in (messages := _stream_messages(logs, group, stream)):
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted event never became readable; stream holds "
                                 f"{messages!r}")
        time.sleep(2)
    assert stale not in messages, f"the expired event was stored: {messages!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
