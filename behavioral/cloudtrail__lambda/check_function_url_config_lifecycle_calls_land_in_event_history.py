"""function-url-config-lifecycle-calls-land-in-event-history."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-url-config-lifecycle-calls-land-in-event-history"
GROUP = "management-events"
SERVICES = ["cloudtrail", "lambda"]

# Event history typically surfaces a management event within 5-15 minutes.
_TRAIL_BUDGET_S = 1200.0
_ROLE_BUDGET_S = 90.0
_ORIGIN = "https://example.com"


def _teardown(undo, *gone_codes):
    """Run ``undo``; return quietly only when AWS says the resource is already gone."""

    def _undo():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return _undo


def _package():
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as archive:
        archive.writestr("app.py", "def handler(event, context):\n    return {'ok': True}\n")
    return raw.getvalue()


def _role(ctx, iam):
    name = ctx.unique_name("sim2real-xsvc-urltrail-")[:64]
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "lambda.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _function(ctx, lam, role_arn):
    name = ctx.unique_name("sim2real-xsvc-urltrail-fn-")[:64]
    give_up = time.monotonic() + _ROLE_BUDGET_S
    pause = 1.0
    while True:
        try:
            lam.create_function(FunctionName=name, Runtime="python3.13", Role=role_arn,
                                Handler="app.handler", Code={"ZipFile": _package()},
                                Tags={"sim2real": CHECK})
            break
        except ClientError as err:
            # A role IAM has only just created cannot be assumed by Lambda for a few seconds.
            if (err.response["Error"]["Code"] != "InvalidParameterValueException"
                    or time.monotonic() > give_up):
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 45})
    return name


def _own_events(ct, fn_name, since):
    """Every Lambda event since ``since`` whose request named ``fn_name``, by eventName."""
    found = {}
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": "lambda.amazonaws.com"}],
        StartTime=since)
    for page in pages:
        for summary in page["Events"]:
            record = json.loads(summary["CloudTrailEvent"])
            params = record.get("requestParameters") or {}
            if params.get("functionName") == fn_name:
                found.setdefault(record["eventName"], []).append(record)
    return found


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each function URL configuration call (create, get, update, list, delete) is recorded in
    CloudTrail event history once, as a management event whose request parameters name the
    function; the create's record carries its auth type and the update's its CORS origins.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html
    """
    iam, lam, ct = ctx.client("iam"), ctx.client("lambda"), ctx.client("cloudtrail")
    since = datetime.now(timezone.utc) - timedelta(minutes=2)
    fn_name = _function(ctx, lam, _role(ctx, iam))

    created = lam.create_function_url_config(FunctionName=fn_name, AuthType="AWS_IAM")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    assert created["AuthType"] == "AWS_IAM", f"created AuthType {created['AuthType']!r}"
    lam.get_function_url_config(FunctionName=fn_name)
    lam.update_function_url_config(FunctionName=fn_name, Cors={"AllowOrigins": [_ORIGIN]})
    listed = lam.list_function_url_configs(FunctionName=fn_name)["FunctionUrlConfigs"]
    assert [c["Cors"]["AllowOrigins"] for c in listed] == [[_ORIGIN]], (
        f"ListFunctionUrlConfigs after the update: {listed!r}")
    lam.delete_function_url_config(FunctionName=fn_name)

    want = {"CreateFunctionUrlConfig", "GetFunctionUrlConfig", "UpdateFunctionUrlConfig",
            "ListFunctionUrlConfigs", "DeleteFunctionUrlConfig"}
    deadline = time.monotonic() + min(_TRAIL_BUDGET_S, ctx.time_left() - 60)
    pause = 2.0
    while True:
        events = _own_events(ct, fn_name, since)
        if want <= set(events):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"event history never showed {sorted(want - set(events))!r}; "
                f"events for the function: {sorted(events)!r}")
        # Back off: LookupEvents allows two requests a second per account and delivery takes minutes.
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)

    url_events = {name: recs for name, recs in events.items() if "FunctionUrl" in name}
    counts = {name: len(recs) for name, recs in url_events.items()}
    assert counts == {name: 1 for name in want}, f"events per URL call: {counts!r}"
    rec = {name: recs[0] for name, recs in url_events.items()}
    for name, record in rec.items():
        assert record["eventSource"] == "lambda.amazonaws.com", (
            f"{name} eventSource {record['eventSource']!r}")
        assert record["eventCategory"] == "Management", (
            f"{name} eventCategory {record.get('eventCategory')!r}")
        assert record["awsRegion"] == ctx.region and record["recipientAccountId"] == ctx.account, (
            f"{name} recorded for another region or account: {record['awsRegion']!r}")
        assert "errorCode" not in record, f"{name} recorded an error: {record.get('errorCode')!r}"
    read_only = {name: record["readOnly"] for name, record in rec.items()}
    assert read_only == {"CreateFunctionUrlConfig": False, "GetFunctionUrlConfig": True,
                         "UpdateFunctionUrlConfig": False, "ListFunctionUrlConfigs": True,
                         "DeleteFunctionUrlConfig": False}, f"readOnly per event: {read_only!r}"
    create_params = rec["CreateFunctionUrlConfig"]["requestParameters"]
    assert create_params.get("authType") == "AWS_IAM", f"create parameters: {create_params!r}"
    update_params = rec["UpdateFunctionUrlConfig"]["requestParameters"]
    assert update_params.get("cors") == {"allowOrigins": [_ORIGIN]}, (
        f"update parameters: {update_params!r}")

    gone = None
    try:
        lam.get_function_url_config(FunctionName=fn_name)
    except ClientError as err:
        gone = (err.response["Error"]["Code"], err.response["Error"].get("Message"))
    assert gone == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"GetFunctionUrlConfig after delete: {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
