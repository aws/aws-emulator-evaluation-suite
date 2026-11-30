"""log-format-switch-to-json-leaves-earlier-text-events-as-written."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-format-switch-to-json-leaves-earlier-text-events-as-written"
GROUP = "logs"
SERVICES = ["lambda", "logs"]

SOURCE = """\
def handler(event, context):
    print("mark=" + event["mark"])
    return "done"
"""

BASIC_EXEC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _teardown(undo, *gone: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _do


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


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fmt.py", source)
    return buf.getvalue()


def _role(ctx, iam) -> str:
    """An execution role with the managed basic-logging policy, removed at the end."""
    name = ctx.unique_name("sim2real-xsvc-fmt-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=BASIC_EXEC)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=BASIC_EXEC), "NoSuchEntity"))
    return arn


def _create(lam, **kwargs) -> None:
    """CreateFunction with a bounded retry while the fresh role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=kwargs["FunctionName"], WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _events(logs, group: str) -> list:
    try:
        pages = logs.get_paginator("filter_log_events").paginate(logGroupName=group)
        return [ev for page in pages for ev in page["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _json_or_none(message: str):
    try:
        doc = json.loads(message)
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def _wait_for(logs, group: str, done, what: str, budget_s: float = 120.0) -> list:
    """Poll the group's events until ``done(events)`` holds."""
    deadline = time.monotonic() + budget_s
    evs: list = []
    while time.monotonic() < deadline:
        evs = _events(logs, group)
        if done(evs):
            return evs
        time.sleep(3)
    raise AssertionError(f"{what} not seen in {group} within {budget_s}s; {len(evs)} events read")


def _invoke(lam, fn: str, mark: str) -> str:
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"mark": mark}).encode())
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke answered {resp['StatusCode']!r}, FunctionError {resp.get('FunctionError')!r}"
    )
    return resp["ResponseMetadata"]["RequestId"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """Switching a function from Text to JSON log format applies only to invocations after the
    update: events already stored stay byte-identical plain text, and the next invocation's
    platform records arrive as JSON objects keyed by its request id.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _role(ctx, ctx.client("iam"))
    fn = ctx.unique_name("sim2real-xsvc-fmt-")
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    _create(
        lam, FunctionName=fn, Runtime="python3.13", Role=role, Handler="fmt.handler",
        Code={"ZipFile": _zip(SOURCE)}, MemorySize=128, Timeout=20,
        LoggingConfig={"LogFormat": "Text"}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    first_mark = ctx.unique_name("m1-")
    first = _invoke(lam, fn, first_mark)
    before = _wait_for(
        logs, group, lambda evs: any(e["message"].startswith(f"REPORT RequestId: {first}")
                                     for e in evs),
        f"the Text REPORT line of request {first}",
    )
    stored = {e["eventId"]: e["message"] for e in before
              if first in e["message"] or first_mark in e["message"]}
    assert f"START RequestId: {first} Version: $LATEST\n" in stored.values(), (
        f"Text-format START line missing for the first request: {sorted(stored.values())!r}"
    )
    assert f"mark={first_mark}\n" in stored.values(), (
        f"handler line missing for the first request: {sorted(stored.values())!r}"
    )

    lam.update_function_configuration(FunctionName=fn, LoggingConfig={"LogFormat": "JSON"})
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    cfg = lam.get_function_configuration(FunctionName=fn)["LoggingConfig"]
    assert cfg.get("LogFormat") == "JSON", f"LoggingConfig after the update was {cfg!r}"

    second = _invoke(lam, fn, ctx.unique_name("m2-"))

    def _json_report(evs) -> bool:
        for e in evs:
            doc = _json_or_none(e["message"])
            if doc and doc.get("type") == "platform.report" and \
                    doc.get("record", {}).get("requestId") == second:
                return True
        return False

    after = _wait_for(logs, group, _json_report, f"the JSON platform.report of request {second}")

    now = {e["eventId"]: e["message"] for e in after}
    changed = {k: (v, now.get(k)) for k, v in stored.items() if now.get(k) != v}
    assert changed == {}, f"events stored before the switch changed or vanished: {changed!r}"
    assert all(_json_or_none(v) is None for v in stored.values()), (
        f"an event stored before the switch now reads as JSON: {sorted(stored.values())!r}"
    )

    second_docs = [d for d in (_json_or_none(m) for m in now.values())
                   if d and d.get("record", {}).get("requestId") == second]
    kinds = sorted({d.get("type") for d in second_docs})
    assert "platform.start" in kinds and "platform.report" in kinds, (
        f"JSON platform record types for the second request were {kinds!r}"
    )
    text_lines = [m for m in now.values() if m.startswith(f"START RequestId: {second}")]
    assert text_lines == [], f"the second request still wrote Text START lines: {text_lines!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
