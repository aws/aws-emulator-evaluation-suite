"""duplicate-function-url-config-rejected-and-url-calls-audited."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "duplicate-function-url-config-rejected-and-url-calls-audited"
GROUP = "function-url-audit"
SERVICES = ["cloudtrail", "lambda"]

_SOURCE = "lambda.amazonaws.com"
_URL_OPS = ("CreateFunctionUrlConfig", "GetFunctionUrlConfig", "UpdateFunctionUrlConfig",
            "ListFunctionUrlConfigs", "DeleteFunctionUrlConfig")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` whose failure raises, except on the resource's not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=120.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise otherwise."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


_CONFLICT_HEAD = "Failed to create function url config for [functionArn = "
_CONFLICT_TAIL = "FunctionUrlConfig exists for this Lambda function"


def _is_conflict(fn, code, message) -> bool:
    """The duplicate-URL refusal: its code, its fixed head and tail, the function's name between."""
    return (code == "ResourceConflictException" and isinstance(message, str)
            and message.startswith(_CONFLICT_HEAD) and message.endswith(_CONFLICT_TAIL)
            and f":function:{fn}]" in message)


def _make_function(ctx, iam, lam, logs) -> str:
    role = ctx.unique_name("sim2real-xsvc-urlaudit-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-urlaudit-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", "def handler(event, context):\n    return {'statusCode': 200}\n")
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="app.handler", Role=role_arn,
                Code={"ZipFile": buf.getvalue()}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assume" not in msg:
                raise
            time.sleep(min(2 ** attempt, 8))
    else:
        raise AssertionError("the new execution role never became assumable by Lambda")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _url_events(ct, fn, since):
    """Every function-URL CloudTrail record since ``since`` that names function ``fn``."""
    found = []
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": _SOURCE}],
        StartTime=since, EndTime=datetime.now(timezone.utc) + timedelta(minutes=5),
    )
    for page in pages:
        for ev in page["Events"]:
            if ev.get("EventName") not in _URL_OPS:
                continue
            rec = json.loads(ev["CloudTrailEvent"])
            params = rec.get("requestParameters") or {}
            if fn in json.dumps(params):
                found.append(rec)
    return found


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateFunctionUrlConfig on a function that has a URL is refused, and CloudTrail
    records that refusal with its error code beside the five URL operations that succeeded.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/urls-monitoring.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    ct = ctx.client("cloudtrail")
    fn = _make_function(ctx, iam, lam, logs)
    since = datetime.now(timezone.utc) - timedelta(minutes=1)

    created = lam.create_function_url_config(FunctionName=fn, AuthType="AWS_IAM")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=fn),
                             "ResourceNotFoundException"))
    url = created["FunctionUrl"]

    dup = _refusal(lambda: lam.create_function_url_config(FunctionName=fn, AuthType="AWS_IAM"))
    assert _is_conflict(fn, *dup), (
        f"duplicate create: expected ResourceConflictException {_CONFLICT_HEAD!r}...the "
        f"function's ARN...{_CONFLICT_TAIL!r}, got {dup[0]!r} {len(dup[1] or '')}-char message")
    after = lam.get_function_url_config(FunctionName=fn)
    assert (after["FunctionUrl"], after["AuthType"]) == (url, "AWS_IAM"), (
        f"the refused duplicate changed the URL config: {after['AuthType']!r}, "
        f"same URL {after['FunctionUrl'] == url}")

    cors = {"AllowOrigins": ["https://example.com"], "MaxAge": 60}
    lam.update_function_url_config(FunctionName=fn, Cors=cors)
    listed = [c["FunctionUrl"] for c in lam.list_function_url_configs(FunctionName=fn)
              ["FunctionUrlConfigs"]]
    assert listed == [url], f"ListFunctionUrlConfigs listed {len(listed)} URLs, expected the one"
    lam.delete_function_url_config(FunctionName=fn)
    missing = "The resource you requested does not exist."
    gone = _refusal(lambda: lam.get_function_url_config(FunctionName=fn))
    assert gone == ("ResourceNotFoundException", missing), (
        f"read after delete: expected ResourceNotFoundException {missing!r}, got {gone!r}")

    # Management events reach LookupEvents minutes after the call; LookupEvents allows 2 TPS.
    recs, deadline, pause = [], time.monotonic() + 1200, 2.0
    while True:
        recs = _url_events(ct, fn, since)
        if len(recs) >= 7:
            break
        assert time.monotonic() < deadline, (
            f"after 1200s CloudTrail holds {sorted(r['eventName'] for r in recs)!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)

    for rec in recs:
        assert (rec.get("eventSource"), rec.get("awsRegion"), rec.get("eventCategory")) == (
            _SOURCE, ctx.region, "Management"), (
            f"{rec['eventName']} recorded source/region/category "
            f"{(rec.get('eventSource'), rec.get('awsRegion'), rec.get('eventCategory'))!r}")
    conflicts = [r for r in recs if r.get("errorCode") == "ResourceConflictException"]
    assert len(conflicts) == 1 and _is_conflict(fn, "ResourceConflictException",
                                                conflicts[0].get("errorMessage")), (
        f"CloudTrail holds {len(conflicts)} conflict records; expected one whose errorMessage is "
        f"{_CONFLICT_HEAD!r}...the function's ARN...{_CONFLICT_TAIL!r}")
    named = {"functionName": fn}
    want = sorted([
        ("CreateFunctionUrlConfig", None, None, False, {"authType": "AWS_IAM", **named}),
        ("CreateFunctionUrlConfig", "ResourceConflictException", "conflict", False,
         {"authType": "AWS_IAM", **named}),
        ("GetFunctionUrlConfig", None, None, True, named),
        ("UpdateFunctionUrlConfig", None, None, False,
         {"cors": {"allowOrigins": ["https://example.com"], "maxAge": 60}, **named}),
        ("ListFunctionUrlConfigs", None, None, True, named),
        ("DeleteFunctionUrlConfig", None, None, False, named),
        ("GetFunctionUrlConfig", "ResourceNotFoundException", missing, True, named),
    ], key=repr)
    got = sorted([(r["eventName"], r.get("errorCode"),
                   "conflict" if r in conflicts else r.get("errorMessage"), r.get("readOnly"),
                   r.get("requestParameters")) for r in recs], key=repr)
    assert got == want, f"CloudTrail URL records: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
