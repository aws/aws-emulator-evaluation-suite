"""deleted-default-log-group-is-recreated-by-the-next-invocation."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-default-log-group-is-recreated-by-the-next-invocation"
GROUP = "logs"
SERVICES = ["lambda", "logs"]

_CODE = """\
def main(event, context):
    print("emit " + event["word"])
    return "ok"
"""

_STREAM = re.compile(r"^(\d{4})/(\d{2})/(\d{2})/\[\$LATEST\][0-9a-f]{32}$")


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


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("entry.py", _CODE)
    return buf.getvalue()


def _lambda_role(ctx, iam, fn: str) -> str:
    """A role Lambda assumes, allowed to create and write the function's default log group."""
    role = ctx.unique_name("sim2real-xsvc-rec-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    lg = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}"
    iam.put_role_policy(RoleName=role, PolicyName="default-group", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": [lg, f"{lg}:*"]}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="default-group"),
        "NoSuchEntity"))
    return arn


def _make_function(lam, fn: str, role_arn: str) -> None:
    """CreateFunction with no LoggingConfig, retried while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="entry.main",
                Code={"ZipFile": _archive()}, MemorySize=128, Timeout=15,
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


def _described(logs, group: str) -> list[dict]:
    pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=group)
    return [g for page in pages for g in page["logGroups"] if g["logGroupName"] == group]


def _events(logs, group: str) -> list[dict]:
    try:
        return [e for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group) for e in page["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _invoke_and_await(lam, logs, fn: str, group: str, word: str) -> tuple[str, list[dict]]:
    """Invoke once and poll the default group until that request's REPORT line is stored."""
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"word": word}).encode())
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke answered {resp['StatusCode']!r} with error {resp.get('FunctionError')!r}"
    )
    rid = resp["ResponseMetadata"]["RequestId"]
    deadline = time.monotonic() + 120
    while True:
        evs = _events(logs, group)
        if any(e["message"].startswith(f"REPORT RequestId: {rid}") for e in evs):
            return rid, evs
        assert time.monotonic() < deadline, (
            f"the REPORT line for the invocation carrying {word!r} never reached {group} in 120 s"
        )
        time.sleep(3)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A function with no logging configuration writes to /aws/lambda/<name>, and once that group is
    deleted the next invocation creates it again and writes that invocation's lines into it.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-rec-")
    group = f"/aws/lambda/{fn}"
    role_arn = _lambda_role(ctx, ctx.client("iam"), fn)

    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    _make_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    cfg = lam.get_function_configuration(FunctionName=fn)["LoggingConfig"]
    assert cfg == {"LogFormat": "Text", "LogGroup": group}, (
        f"an unconfigured function reports LoggingConfig {cfg!r}, expected Text into {group!r}"
    )
    assert _described(logs, group) == [], (
        f"{group} exists before the function was ever invoked"
    )

    first_word = ctx.unique_name("sim2real-one-")
    day_before = datetime.now(timezone.utc).date()
    _, first_events = _invoke_and_await(lam, logs, fn, group, first_word)
    day_after = datetime.now(timezone.utc).date()
    assert [e for e in first_events if e["message"].rstrip("\n") == f"emit {first_word}"], (
        f"the first invocation's print never reached {group}"
    )
    created = _described(logs, group)
    assert len(created) == 1 and "retentionInDays" not in created[0], (
        f"the group Lambda created reads {created!r}; expected one group with no retention set"
    )
    for stream in {e["logStreamName"] for e in first_events}:
        m = _STREAM.match(stream)
        assert m, f"stream name {stream!r} is not yyyy/mm/dd/[$LATEST]<32 hex>"
        named = datetime(int(m[1]), int(m[2]), int(m[3]), tzinfo=timezone.utc).date()
        assert day_before <= named <= day_after, (
            f"stream is dated {named}, outside the UTC invocation day(s) {day_before}..{day_after}"
        )

    logs.delete_log_group(logGroupName=group)
    gone = time.monotonic() + 60
    while _described(logs, group):
        assert time.monotonic() < gone, f"{group} still listed 60 s after DeleteLogGroup"
        time.sleep(2)

    second_word = ctx.unique_name("sim2real-two-")
    second_rid, second_events = _invoke_and_await(lam, logs, fn, group, second_word)
    texts = [e["message"].rstrip("\n") for e in second_events]
    assert texts.count(f"emit {second_word}") == 1, (
        f"the recreated group holds the second invocation's print {texts.count(f'emit {second_word}')} times"
    )
    assert any(t.startswith(f"START RequestId: {second_rid} ") for t in texts), (
        "the recreated group lacks the second invocation's START line"
    )
    assert len(_described(logs, group)) == 1, f"{group} is not listed after the second invocation"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
