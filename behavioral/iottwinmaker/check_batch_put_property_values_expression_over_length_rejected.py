"""batch-put-property-values-expression-over-length-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-property-values-expression-over-length-rejected"
GROUP = "data-plane"
SERVICES = ["iottwinmaker"]

# The writer keeps each value it is handed as one object in the bucket and refuses nothing,
# so the bucket shows exactly which values the service passed on; as a reader it holds no history.
_WRITER = '''
import json
import os
import uuid

import boto3

_store = boto3.client("s3")


def handler(event, context):
    if "entries" not in event:
        return {"propertyValues": []}
    for entry in event["entries"]:
        for point in entry["propertyValues"]:
            _store.put_object(Bucket=os.environ["NOTES"], Key="writes/" + uuid.uuid4().hex,
                              Body=json.dumps(point["value"]).encode())
    return {"errorEntries": []}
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
    name = ctx.unique_name("sim2real-behav-tmx-")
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


def _written(s3, bucket):
    values = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="writes/"):
        for item in page.get("Contents", []):
            values.append(json.loads(s3.get_object(Bucket=bucket, Key=item["Key"])["Body"].read()))
    return values


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchPutPropertyValues hands a value expression of 316 characters, the documented maximum, to
    the data writer, and refuses one of 317 with a ValidationException before any writer runs.

    Reference: https://docs.aws.amazon.com/iot-twinmaker/latest/apireference/API_DataValue.html
    Reference: https://docs.aws.amazon.com/iot-twinmaker/latest/apireference/API_BatchPutPropertyValues.html
    Reference: https://docs.aws.amazon.com/iot-twinmaker/latest/guide/data-connector-interfaces.html
    """
    tm = ctx.client("iottwinmaker")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    bucket = ctx.unique_name("sim2real-behav-tmx-").lower()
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

    writer = ctx.unique_name("sim2real-behav-tmx-writer-")
    writer_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{writer}"
    writer_role = _role(ctx, iam, "lambda.amazonaws.com", [objects])
    workspace_role = _role(ctx, iam, "iottwinmaker.amazonaws.com", [objects, listing, {
        "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": writer_arn}])

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("writer.py", _WRITER)
    _propagating(lambda: lam.create_function(
        FunctionName=writer, Runtime="python3.13", Handler="writer.handler", Role=writer_role,
        Code={"ZipFile": archive.getvalue()}, Timeout=20, MemorySize=128,
        Environment={"Variables": {"NOTES": bucket}}, Tags={"sim2real": CHECK}),
        ("InvalidParameterValueException",))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=writer), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=writer, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    workspace = ctx.unique_name("sim2real-behav-tmx-ws-")
    _propagating(lambda: tm.create_workspace(
        workspaceId=workspace, s3Location=bucket_arn, role=workspace_role, tags={"sim2real": CHECK}),
        ("ValidationException", "AccessDeniedException"))

    def _drop_workspace():
        tm.delete_workspace(workspaceId=workspace)
        _until_gone(lambda: tm.get_workspace(workspaceId=workspace), "ResourceNotFoundException", "workspace")

    ctx.on_cleanup(_teardown(_drop_workspace, "ResourceNotFoundException"))

    ctype = ctx.unique_name("sim2real.behav.tmx.")
    tm.create_component_type(
        workspaceId=workspace, componentTypeId=ctype,
        functions={fn: {"implementedBy": {"lambda": {"arn": writer_arn}}} for fn in ("dataReader", "dataWriter")},
        propertyDefinitions={"formula": {"dataType": {"type": "STRING"}, "isTimeSeries": True,
                                      "isStoredExternally": True}})

    def _drop_ctype():
        tm.delete_component_type(workspaceId=workspace, componentTypeId=ctype)
        _until_gone(lambda: tm.get_component_type(workspaceId=workspace, componentTypeId=ctype),
                    "ResourceNotFoundException", "component type")

    ctx.on_cleanup(_teardown(_drop_ctype, "ResourceNotFoundException"))
    _until_state(lambda: tm.get_component_type(workspaceId=workspace, componentTypeId=ctype),
                 "ACTIVE", "component type")

    entity = ctx.unique_name("sim2real-behav-tmx-entity-")
    tm.create_entity(workspaceId=workspace, entityId=entity, entityName=entity,
                     components={"panel": {"componentTypeId": ctype}})

    def _drop_entity():
        tm.delete_entity(workspaceId=workspace, entityId=entity)
        _until_gone(lambda: tm.get_entity(workspaceId=workspace, entityId=entity),
                    "ResourceNotFoundException", "entity")

    ctx.on_cleanup(_teardown(_drop_entity, "ResourceNotFoundException"))
    _until_state(lambda: tm.get_entity(workspaceId=workspace, entityId=entity), "ACTIVE", "entity")

    def _put(expression):
        return tm.batch_put_property_values(workspaceId=workspace, entries=[{
            "entityPropertyReference": {"entityId": entity, "componentName": "panel",
                                        "propertyName": "formula"},
            "propertyValues": [{"time": "2026-03-01T08:00:00Z", "value": {"expression": expression}}]}])

    # An expression is a parameter reference, ${Parameters.<name>}; the name pads it to the bound.
    longest = "${Parameters.v" + "k" * (316 - len("${Parameters.v}")) + "}"
    assert len(longest) == 316, f"the padded expression is {len(longest)} characters"
    accepted = _put(longest)
    assert accepted["errorEntries"] == [], (
        f"a 316-character expression came back in errorEntries: {accepted['errorEntries']!r}")
    stored = _written(s3, bucket)
    assert stored == [{"expression": longest}], (
        f"the writer was handed {len(stored)} value(s) of keys {[sorted(v) for v in stored]!r}, "
        "expected the one 316-character expression")

    too_long = longest[:-1] + "k}"
    refused = _refusal(lambda: _put(too_long))
    assert refused == ("ValidationException", (
        f"1 validation error detected: Value '{too_long}' at "
        "'entries.1.member.propertyValues.1.member.value.expression' failed to satisfy constraint: "
        "Member must have length less than or equal to 316")), (
        f"a 317-character expression was answered with {refused!r}")
    after = _written(s3, bucket)
    assert after == [{"expression": longest}], (
        f"after the refused write the writer holds {len(after)} value(s); the refused one must never reach it")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
