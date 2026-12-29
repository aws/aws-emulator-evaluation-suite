"""property-value-history-unknown-order-by-time-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "property-value-history-unknown-order-by-time-rejected"
GROUP = "data-plane"
SERVICES = ["iottwinmaker"]

# The reader notes every orderByTime it is handed in the bucket, then answers with one point
# whose value is that same orderByTime, so both the reply and the bucket show what arrived.
_READER = '''
import os
import uuid

import boto3

_store = boto3.client("s3")


def handler(event, context):
    order = event.get("orderByTime") or "UNSET"
    _store.put_object(Bucket=os.environ["NOTES"], Key="orders/" + uuid.uuid4().hex, Body=order.encode())
    series = []
    for prop in event["selectedProperties"]:
        series.append({
            "entityPropertyReference": {"entityId": event["entityId"],
                                        "componentName": event["componentName"],
                                        "propertyName": prop},
            "values": [{"time": "2026-03-01T08:00:00Z", "value": {"stringValue": order}}],
        })
    return {"propertyValues": series}
'''


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """(code, message) of the error ``call()`` raises; a success raises instead."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but answered {result!r}")


def _until_gone(read, code, what, budget_s=150.0):
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == code:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _until_state(read, want, what, budget_s=150.0):
    deadline = time.monotonic() + budget_s
    while True:
        state = read()["status"]["state"]
        if state == want:
            return
        if state == "ERROR" or time.monotonic() > deadline:
            raise AssertionError(f"{what} is {state!r}, expected {want!r}")
        time.sleep(2)


def _propagating(call, codes, attempts=10):
    """``call()``, retried with backoff while a new role is not yet usable by the caller."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 12.0)
    raise AssertionError("unreachable")


def _empty_and_delete(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _role(ctx, iam, principal, statements):
    name = ctx.unique_name("sim2real-behav-tmo-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def _drop(n=name):
        try:
            iam.delete_role_policy(RoleName=n, PolicyName="inline")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=n)

    ctx.on_cleanup(_teardown(_drop, "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    return arn


def _orders_seen(s3, bucket):
    seen = set()
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="orders/"):
        for item in page.get("Contents", []):
            seen.add(s3.get_object(Bucket=bucket, Key=item["Key"])["Body"].read().decode())
    return seen


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetPropertyValueHistory refuses an orderByTime outside ASCENDING and DESCENDING with a
    ValidationException before any data reader runs, and hands each allowed value to the reader.

    Reference: https://docs.aws.amazon.com/iot-twinmaker/latest/apireference/API_GetPropertyValueHistory.html
    Reference: https://docs.aws.amazon.com/iot-twinmaker/latest/guide/data-connector-interfaces.html
    """
    tm = ctx.client("iottwinmaker")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    bucket = ctx.unique_name("sim2real-behav-tmo-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:aws:s3:::{bucket}"
    objects = {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
               "Resource": f"{bucket_arn}/*"}
    listing = {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"], "Resource": bucket_arn}

    reader = ctx.unique_name("sim2real-behav-tmo-reader-")
    reader_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{reader}"
    reader_role = _role(ctx, iam, "lambda.amazonaws.com", [objects])
    workspace_role = _role(ctx, iam, "iottwinmaker.amazonaws.com", [objects, listing, {
        "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": reader_arn}])

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("reader.py", _READER)
    _propagating(lambda: lam.create_function(
        FunctionName=reader, Runtime="python3.13", Handler="reader.handler", Role=reader_role,
        Code={"ZipFile": archive.getvalue()}, Timeout=20, MemorySize=128,
        Environment={"Variables": {"NOTES": bucket}}, Tags={"sim2real": CHECK}),
        ("InvalidParameterValueException",))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=reader), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=reader, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    workspace = ctx.unique_name("sim2real-behav-tmo-ws-")
    _propagating(lambda: tm.create_workspace(
        workspaceId=workspace, s3Location=bucket_arn, role=workspace_role, tags={"sim2real": CHECK}),
        ("ValidationException", "AccessDeniedException"))

    def _drop_workspace():
        tm.delete_workspace(workspaceId=workspace)
        _until_gone(lambda: tm.get_workspace(workspaceId=workspace), "ResourceNotFoundException", "workspace")

    ctx.on_cleanup(_teardown(_drop_workspace, "ResourceNotFoundException"))

    ctype = ctx.unique_name("sim2real.behav.tmo.")
    tm.create_component_type(
        workspaceId=workspace, componentTypeId=ctype,
        functions={"dataReader": {"implementedBy": {"lambda": {"arn": reader_arn}}}},
        propertyDefinitions={"mode": {"dataType": {"type": "STRING"}, "isTimeSeries": True,
                                      "isStoredExternally": True}})

    def _drop_ctype():
        tm.delete_component_type(workspaceId=workspace, componentTypeId=ctype)
        _until_gone(lambda: tm.get_component_type(workspaceId=workspace, componentTypeId=ctype),
                    "ResourceNotFoundException", "component type")

    ctx.on_cleanup(_teardown(_drop_ctype, "ResourceNotFoundException"))
    _until_state(lambda: tm.get_component_type(workspaceId=workspace, componentTypeId=ctype),
                 "ACTIVE", "component type")

    entity = ctx.unique_name("sim2real-behav-tmo-entity-")
    tm.create_entity(workspaceId=workspace, entityId=entity, entityName=entity,
                     components={"panel": {"componentTypeId": ctype}})

    def _drop_entity():
        tm.delete_entity(workspaceId=workspace, entityId=entity)
        _until_gone(lambda: tm.get_entity(workspaceId=workspace, entityId=entity),
                    "ResourceNotFoundException", "entity")

    ctx.on_cleanup(_teardown(_drop_entity, "ResourceNotFoundException"))
    _until_state(lambda: tm.get_entity(workspaceId=workspace, entityId=entity), "ACTIVE", "entity")

    def _history(order):
        return tm.get_property_value_history(
            workspaceId=workspace, entityId=entity, componentName="panel", selectedProperties=["mode"],
            startTime="2026-03-01T07:00:00Z", endTime="2026-03-01T09:00:00Z", orderByTime=order)

    def _answered(resp):
        return sorted(point["value"]["stringValue"]
                      for series in resp["propertyValues"] for point in series["values"])

    refused = _refusal(lambda: _history("NEWEST_FIRST"))
    assert refused == ("ValidationException", (
        "1 validation error detected: Value 'NEWEST_FIRST' at 'orderByTime' failed to satisfy "
        "constraint: Member must satisfy enum value set: [DESCENDING, ASCENDING]")), (
        f"an unknown orderByTime was answered with {refused!r}")

    descending = _answered(_history("DESCENDING"))
    assert descending == ["DESCENDING"], f"the reader answered {descending!r} for DESCENDING"
    ascending = _answered(_history("ASCENDING"))
    assert ascending == ["ASCENDING"], f"the reader answered {ascending!r} for ASCENDING"

    seen = _orders_seen(s3, bucket)
    assert seen == {"ASCENDING", "DESCENDING"}, (
        f"the reader was handed orderByTime values {sorted(seen)!r}; the refused value must never reach it")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
