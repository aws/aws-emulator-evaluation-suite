"""batch-put-property-values-every-entry-refused-still-answers."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-property-values-every-entry-refused-still-answers"
GROUP = "data-plane"
SERVICES = ["iottwinmaker"]

# CreateEntity without an entityId mints a lowercase UUID for it.
_GENERATED_ENTITY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

_CONNECTOR_SOURCE = '''
import json
import os

import boto3

_s3 = boto3.client("s3")
_BUCKET = os.environ["READINGS_BUCKET"]


def _key_root(ref):
    return "readings/%s/%s/%s/" % (ref["entityId"], ref["componentName"], ref["propertyName"])


def _write(event):
    refused = []
    for entry in event["entries"]:
        ref = entry["entityPropertyReference"]
        below = [p for p in entry["propertyValues"] if p["value"]["doubleValue"] < 0]
        if below:
            reading = below[0]["value"]["doubleValue"]
            refused.append({"errors": [{
                "errorCode": "NegativeReading",
                "errorMessage": "%s reading %s is below zero" % (ref["propertyName"], reading),
                "entry": entry,
            }]})
            continue
        for point in entry["propertyValues"]:
            stamp = point.get("time") or str(point.get("timestamp"))
            _s3.put_object(Bucket=_BUCKET, Key=_key_root(ref) + stamp, Body=json.dumps(point))
    return {"errorEntries": refused}


def _read(event):
    found = []
    for name in event["selectedProperties"]:
        ref = {"entityId": event["entityId"], "componentName": event["componentName"], "propertyName": name}
        listing = _s3.list_objects_v2(Bucket=_BUCKET, Prefix=_key_root(ref))
        points = [json.loads(_s3.get_object(Bucket=_BUCKET, Key=o["Key"])["Body"].read())
                  for o in listing.get("Contents", [])]
        if points:
            found.append({"entityPropertyReference": ref, "values": points})
    return {"propertyValues": found}


def handler(event, context):
    if "entries" in event:
        return _write(event)
    return _read(event)
'''


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _gone(read, not_found, what, budget_s=120.0):
    """Poll ``read()`` until it raises ``not_found``; raise if it is still there at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == not_found:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable after {budget_s}s of waiting for its delete")
        time.sleep(2)


def _empty_bucket_and_delete(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role):
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _make_role(ctx, iam, service, statements):
    role = ctx.unique_name("sim2real-tmw-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="access",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    return arn


def _connector_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("connector.py", _CONNECTOR_SOURCE)
    return buf.getvalue()


def _retry_on(codes, call, what, attempts=10):
    """Run ``call()``, retrying with backoff while a role just created is still propagating."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError(f"{what} never succeeded")


def _await_state(read, want, what, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    while True:
        state = read()["status"]["state"]
        if state == want:
            return
        if state == "ERROR" or time.monotonic() > deadline:
            raise AssertionError(f"{what} reached state {state!r}, expected {want!r}")
        time.sleep(2)


def _readings(tm, workspace, entity, component, prop, start, end):
    """The (time, doubleValue) pairs GetPropertyValueHistory returns for one property, by time."""
    resp = tm.get_property_value_history(
        workspaceId=workspace, entityId=entity, componentName=component,
        selectedProperties=[prop], startTime=start, endTime=end)
    pairs = []
    for series in resp["propertyValues"]:
        if series["entityPropertyReference"]["propertyName"] == prop:
            pairs.extend((point["time"], point["value"]["doubleValue"]) for point in series["values"])
    return [value for _, value in sorted(pairs)]


def _stamp(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _estate(ctx):
    """A workspace whose entity carries one component backed by the check's own connector."""
    tm = ctx.client("iottwinmaker")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    bucket = ctx.unique_name("sim2real-tmw-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    bucket_arn = f"arn:aws:s3:::{bucket}"
    function = ctx.unique_name("sim2real-tmw-fn-")
    function_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{function}"
    store_access = [
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucket*"], "Resource": bucket_arn},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
         "Resource": f"{bucket_arn}/*"},
    ]
    connector_role = _make_role(ctx, iam, "lambda.amazonaws.com", store_access)
    workspace_role = _make_role(ctx, iam, "iottwinmaker.amazonaws.com", store_access + [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": function_arn}])

    _retry_on(("InvalidParameterValueException",), lambda: lam.create_function(
        FunctionName=function, Runtime="python3.13", Handler="connector.handler",
        Role=connector_role, Code={"ZipFile": _connector_zip()}, Timeout=30, MemorySize=128,
        Environment={"Variables": {"READINGS_BUCKET": bucket}}, Tags={"sim2real": CHECK}),
        "CreateFunction")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=function),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=function, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    workspace = ctx.unique_name("sim2real-tmw-ws-")
    _retry_on(("ValidationException", "AccessDeniedException"), lambda: tm.create_workspace(
        workspaceId=workspace, s3Location=bucket_arn, role=workspace_role,
        tags={"sim2real": CHECK}), "CreateWorkspace")

    def _drop_workspace():
        tm.delete_workspace(workspaceId=workspace)
        _gone(lambda: tm.get_workspace(workspaceId=workspace), "ResourceNotFoundException", "workspace")

    ctx.on_cleanup(_teardown(_drop_workspace, "ResourceNotFoundException"))

    component_type = ctx.unique_name("sim2real.tmw.gauge.")
    connector = {"implementedBy": {"lambda": {"arn": function_arn}}}
    series = {"dataType": {"type": "DOUBLE"}, "isTimeSeries": True, "isStoredExternally": True}
    tm.create_component_type(
        workspaceId=workspace, componentTypeId=component_type,
        functions={"dataReader": connector, "dataWriter": connector},
        propertyDefinitions={"Temperature": series, "Humidity": series})

    def _drop_component_type():
        tm.delete_component_type(workspaceId=workspace, componentTypeId=component_type)
        _gone(lambda: tm.get_component_type(workspaceId=workspace, componentTypeId=component_type),
              "ResourceNotFoundException", "component type")

    ctx.on_cleanup(_teardown(_drop_component_type, "ResourceNotFoundException"))
    _await_state(lambda: tm.get_component_type(workspaceId=workspace, componentTypeId=component_type),
                 "ACTIVE", "component type")

    component = "Gauge"
    entity = tm.create_entity(
        workspaceId=workspace, entityName=ctx.unique_name("sim2real-tmw-entity-"),
        components={component: {"componentTypeId": component_type}})["entityId"]

    def _drop_entity():
        tm.delete_entity(workspaceId=workspace, entityId=entity)
        _gone(lambda: tm.get_entity(workspaceId=workspace, entityId=entity),
              "ResourceNotFoundException", "entity")

    ctx.on_cleanup(_teardown(_drop_entity, "ResourceNotFoundException"))
    assert _GENERATED_ENTITY_ID.fullmatch(entity), (
        "CreateEntity entityId is not a lowercase UUID: %d characters" % len(entity))
    _await_state(lambda: tm.get_entity(workspaceId=workspace, entityId=entity), "ACTIVE", "entity")

    return tm, workspace, entity, component


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """When its DataWriter connector refuses every entry, BatchPutPropertyValues still answers 200
    and lists each entry in errorEntries with the connector's code and message, and nothing new
    reads back through GetPropertyValueHistory.

    Reference: https://docs.aws.amazon.com/iot-twinmaker/latest/guide/data-connector-interfaces.html
    Reference: https://docs.aws.amazon.com/iot-twinmaker/latest/apireference/API_BatchPutPropertyValues.html
    """
    tm, workspace, entity, component = _estate(ctx)
    base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=20)
    early, late = _stamp(base), _stamp(base + timedelta(seconds=30))
    window = (_stamp(base - timedelta(minutes=5)), _stamp(base + timedelta(minutes=5)))

    def _point(prop, stamp, reading):
        return {"entityPropertyReference": {"entityId": entity, "componentName": component,
                                            "propertyName": prop},
                "propertyValues": [{"time": stamp, "value": {"doubleValue": reading}}]}

    control = tm.batch_put_property_values(workspaceId=workspace, entries=[
        _point("Temperature", early, 18.75), _point("Humidity", early, 40.0)])
    assert control["errorEntries"] == [], (
        f"valid Temperature and Humidity values were refused: errorEntries={control['errorEntries']!r}")
    before = _readings(tm, workspace, entity, component, "Temperature", *window)
    assert before == [18.75], f"the Temperature control write reads back as {before!r}, expected [18.75]"
    humidity_before = _readings(tm, workspace, entity, component, "Humidity", *window)
    assert humidity_before == [40.0], (
        f"the Humidity control write reads back as {humidity_before!r}, expected [40.0]")

    resp = tm.batch_put_property_values(workspaceId=workspace, entries=[
        _point("Temperature", late, -1.25), _point("Humidity", late, -7.5)])
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"a batch with every entry refused answered HTTP {status!r}, expected 200"
    refusals = set()
    for error_entry in resp["errorEntries"]:
        for error in error_entry["errors"]:
            entry = error["entry"]
            refusals.add((
                entry["entityPropertyReference"]["propertyName"],
                tuple(p["value"]["doubleValue"] for p in entry["propertyValues"]),
                error["errorCode"], error["errorMessage"]))
    expected = {
        ("Temperature", (-1.25,), "NegativeReading", "Temperature reading -1.25 is below zero"),
        ("Humidity", (-7.5,), "NegativeReading", "Humidity reading -7.5 is below zero"),
    }
    assert refusals == expected, f"errorEntries held {sorted(refusals)!r}, expected {sorted(expected)!r}"
    assert len(resp["errorEntries"]) == 2, (
        f"expected one errorEntry per refused entry, got {len(resp['errorEntries'])}")

    after = _readings(tm, workspace, entity, component, "Temperature", *window)
    assert after == [18.75], f"a refused Temperature value was written: it reads {after!r}"
    humidity = _readings(tm, workspace, entity, component, "Humidity", *window)
    assert humidity == [40.0], f"a refused Humidity value was written: it reads {humidity!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
