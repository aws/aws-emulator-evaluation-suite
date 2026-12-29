"""batch-put-property-values-workspace-id-over-128-characters-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-property-values-workspace-id-over-128-characters-rejected"
GROUP = "data-plane"
SERVICES = ["iottwinmaker"]

_CONNECTOR = """
import json
import os

import boto3

_store = boto3.client("s3")
_BUCKET = os.environ["SERIES_BUCKET"]


def _prefix(ref):
    return "series/%s/%s/%s/" % (ref["entityId"], ref["componentName"], ref["propertyName"])


def handler(event, context):
    if "entries" in event:
        for entry in event["entries"]:
            for point in entry["propertyValues"]:
                _store.put_object(Bucket=_BUCKET, Key=_prefix(entry["entityPropertyReference"]) + point["time"],
                                  Body=json.dumps(point))
        return {"errorEntries": []}
    series = []
    for name in event["selectedProperties"]:
        ref = {"entityId": event["entityId"], "componentName": event["componentName"], "propertyName": name}
        keys = [o["Key"] for o in _store.list_objects_v2(Bucket=_BUCKET, Prefix=_prefix(ref)).get("Contents", [])]
        points = [json.loads(_store.get_object(Bucket=_BUCKET, Key=k)["Body"].read()) for k in keys]
        series.append({"entityPropertyReference": ref, "values": points})
    return {"propertyValues": series}
"""

_ID_LIMIT = 128


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but answered {result!r}")


def _settle(read, what, budget_s=150.0):
    """Poll ``read()`` until its status reaches ACTIVE; ERROR or the deadline raises."""
    deadline = time.monotonic() + budget_s
    while True:
        state = read()["status"]["state"]
        if state == "ACTIVE":
            return
        if state == "ERROR" or time.monotonic() > deadline:
            raise AssertionError(f"{what} ended in state {state!r} instead of ACTIVE")
        time.sleep(2)


def _vanish(read, what, budget_s=150.0):
    """Poll ``read()`` until it answers ResourceNotFoundException."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was still readable {budget_s}s after its delete")
        time.sleep(2)


def _purge_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role):
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _reap_log_group(logs, name, reads=3, interval_s=2.0, budget_s=180.0):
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _role(ctx, iam, service, statements):
    name = ctx.unique_name("sim2real-tmbp-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="series-store", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    return arn


def _propagated(call, codes, attempts=8):
    """Run ``call()``, retrying while a role made moments ago is refused as not yet usable."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("series.py", source)
    return buf.getvalue()


def _history(tm, workspace, entity, component, prop, start, end):
    resp = tm.get_property_value_history(
        workspaceId=workspace, entityId=entity, componentName=component,
        selectedProperties=[prop], startTime=start, endTime=end)
    return sorted((p["time"], p["value"]["doubleValue"])
                  for s in resp["propertyValues"] for p in s["values"]
                  if s["entityPropertyReference"]["propertyName"] == prop)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchPutPropertyValues writes through a workspaceId of exactly 128 characters and refuses a
    129-character one with ValidationException, so only the accepted value reads back.

    Reference: https://docs.aws.amazon.com/iot-twinmaker/latest/apireference/API_BatchPutPropertyValues.html
    Reference: https://docs.aws.amazon.com/iot-twinmaker/latest/guide/data-connector-interfaces.html
    """
    tm = ctx.client("iottwinmaker")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-tmbp-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    store = [
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucket*"], "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
         "Resource": f"arn:aws:s3:::{bucket}/*"}]

    function = ctx.unique_name("sim2real-tmbp-fn-")
    function_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{function}"
    log_group = f"/aws/lambda/{function}"
    function_role = _role(ctx, iam, "lambda.amazonaws.com", store + [
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{log_group}:*"}])
    workspace_role = _role(ctx, iam, "iottwinmaker.amazonaws.com", store + [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": function_arn}])

    # Registered before the function exists, so it runs after the function's delete.
    ctx.on_cleanup(lambda: _reap_log_group(logs, log_group))
    _propagated(lambda: lam.create_function(
        FunctionName=function, Runtime="python3.13", Handler="series.handler", Role=function_role,
        Code={"ZipFile": _zip(_CONNECTOR)}, Timeout=30, MemorySize=128,
        Environment={"Variables": {"SERIES_BUCKET": bucket}}, Tags={"sim2real": CHECK}),
        ("InvalidParameterValueException",))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=function), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=function, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    seed = ctx.unique_name("sim2real-tmbp-ws-")
    workspace = (seed + "-" + "w" * _ID_LIMIT)[:_ID_LIMIT]

    def _close():
        tm.delete_workspace(workspaceId=workspace)
        _vanish(lambda: tm.get_workspace(workspaceId=workspace), "workspace")

    # Registered before the create: a create cut short by an error still has its workspace removed.
    ctx.on_cleanup(_teardown(_close, "ResourceNotFoundException"))
    _propagated(lambda: tm.create_workspace(
        workspaceId=workspace, role=workspace_role, s3Location=f"arn:aws:s3:::{bucket}",
        tags={"sim2real": CHECK}), ("ValidationException", "AccessDeniedException"))

    type_id = "com.example.flowmeter"
    connector = {"implementedBy": {"lambda": {"arn": function_arn}}}
    tm.create_component_type(
        workspaceId=workspace, componentTypeId=type_id,
        functions={"dataReader": connector, "dataWriter": connector},
        propertyDefinitions={"flow": {"dataType": {"type": "DOUBLE"}, "isTimeSeries": True,
                                      "isStoredExternally": True}})

    def _drop_type():
        tm.delete_component_type(workspaceId=workspace, componentTypeId=type_id)
        _vanish(lambda: tm.get_component_type(workspaceId=workspace, componentTypeId=type_id),
                "component type")

    ctx.on_cleanup(_teardown(_drop_type, "ResourceNotFoundException"))
    _settle(lambda: tm.get_component_type(workspaceId=workspace, componentTypeId=type_id), "component type")

    entity = ctx.unique_name("sim2real-meter-")
    tm.create_entity(workspaceId=workspace, entityId=entity, entityName=entity,
                     components={"meter": {"componentTypeId": type_id}})

    def _drop_entity():
        tm.delete_entity(workspaceId=workspace, entityId=entity)
        _vanish(lambda: tm.get_entity(workspaceId=workspace, entityId=entity), "entity")

    ctx.on_cleanup(_teardown(_drop_entity, "ResourceNotFoundException"))
    _settle(lambda: tm.get_entity(workspaceId=workspace, entityId=entity), "entity")

    now = datetime.now(timezone.utc).replace(microsecond=0)
    refused_at = (now - timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
    accepted_at = (now - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    window = ((now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
              (now + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    ref = {"entityId": entity, "componentName": "meter", "propertyName": "flow"}

    too_long = workspace + "x"
    got = _refusal(lambda: tm.batch_put_property_values(workspaceId=too_long, entries=[
        {"entityPropertyReference": ref, "propertyValues": [{"time": refused_at, "value": {"doubleValue": 3.25}}]}]))
    expected = ("ValidationException",
                f"1 validation error detected: Value '{too_long}' at 'workspaceId' failed to satisfy "
                f"constraint: Member must have length less than or equal to {_ID_LIMIT}")
    assert got == expected, f"a 129-character workspaceId was refused with {got!r}, expected {expected!r}"

    resp = tm.batch_put_property_values(workspaceId=workspace, entries=[
        {"entityPropertyReference": ref, "propertyValues": [{"time": accepted_at, "value": {"doubleValue": 7.5}}]}])
    assert resp["errorEntries"] == [], f"the 128-character workspaceId write reported {resp['errorEntries']!r}"

    series = _history(tm, workspace, entity, "meter", "flow", *window)
    assert [value for _, value in series] == [7.5], (
        f"the flow series reads {series!r}; expected only the value written through the 128-character id")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
