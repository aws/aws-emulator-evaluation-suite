"""get-property-value-connector-failure-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-property-value-connector-failure-rejected"
GROUP = "data-plane"
SERVICES = ["iottwinmaker"]

# Answers each selected property with the entity id reversed; raises for an entity id ending "-broken".
_READER_SOURCE = '''
def handler(event, context):
    entity = event["entityId"]
    if entity.endswith("-broken"):
        raise RuntimeError("reader declines this entity")
    return {
        "propertyValues": {
            name: {
                "propertyReference": {
                    "entityId": entity,
                    "componentName": event["componentName"],
                    "propertyName": name,
                },
                "propertyValue": {"stringValue": entity[::-1]},
            }
            for name in event["selectedProperties"]
        }
    }
'''


def _refusal(fn):
    """(code, message, HTTP status) of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"].get("HTTPStatusCode")
    raise AssertionError(f"expected GetPropertyValue to be refused, it answered {result.get('propertyValues')!r}")


def _teardown(undo, *not_found):
    """A cleanup where only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_gone(read, label):
    """Poll ``read()`` until it answers ResourceNotFoundException; a delete here finishes asynchronously."""
    for _ in range(25):
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"{label} was still readable 50 s after its delete")


def _settled(read, label):
    """Poll ``read()`` until its status state is ACTIVE; ERROR fails at once with the reported error."""
    status = {}
    for _ in range(25):
        status = read().get("status", {})
        if status.get("state") == "ACTIVE":
            return
        if status.get("state") == "ERROR":
            raise AssertionError(f"{label} reached ERROR: {status!r}")
        time.sleep(2)
    raise AssertionError(f"{label} never became ACTIVE; last status {status!r}")


def _retry_propagation(fn, codes):
    """Retry ``fn`` while a just-created IAM role is not yet usable, at most 10 attempts with backoff."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("unreachable")


def _empty_and_delete(s3, bucket):
    """Delete whatever the workspace wrote into its bucket, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _role(iam, name, service):
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    return iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetPropertyValue on an externally stored property answers 424 ConnectorFailureException when
    the reader Lambda throws, while the same reader serves a sibling entity and the failing entity's
    TwinMaker-stored property still resolves without the connector.
    """
    tm = ctx.client("iottwinmaker")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    bucket = ctx.unique_name("sim2real-twin-store-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))

    fn_name = ctx.unique_name("sim2real-twin-reader-")
    # The workspace role's invoke grant names the function before it exists.
    planned_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"

    exec_role = ctx.unique_name("sim2real-twin-fnrole-")
    exec_arn = _role(iam, exec_role, "lambda.amazonaws.com")
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=exec_role), "NoSuchEntity"))

    ws_role = ctx.unique_name("sim2real-twin-wsrole-")
    ws_role_arn = _role(iam, ws_role, "iottwinmaker.amazonaws.com")
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=ws_role), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:GetObject", "s3:ListBucket", "s3:PutObject",
                                       "s3:DeleteObject"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": planned_arn},
    ]}
    iam.put_role_policy(RoleName=ws_role, PolicyName="twin-reader", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=ws_role, PolicyName="twin-reader"),
                             "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("reader.py", _READER_SOURCE)
    fn_arn = _retry_propagation(
        lambda: lam.create_function(
            FunctionName=fn_name, Runtime="python3.13", Role=exec_arn, Handler="reader.handler",
            Code={"ZipFile": archive.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
        )["FunctionArn"],
        ("InvalidParameterValueException",),
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    assert fn_arn == planned_arn, f"the function ARN {fn_arn!r} differs from the one the role grants"

    ws = ctx.unique_name("sim2real-twin-ws-")
    _retry_propagation(
        lambda: tm.create_workspace(workspaceId=ws, s3Location=f"arn:aws:s3:::{bucket}", role=ws_role_arn,
                                    tags={"sim2real": CHECK}),
        ("ValidationException", "AccessDeniedException"),
    )
    ctx.on_cleanup(_teardown(lambda: tm.delete_workspace(workspaceId=ws), "ResourceNotFoundException"))

    ct = "sim2real.twin.externalreader"
    tm.create_component_type(
        workspaceId=ws, componentTypeId=ct,
        functions={"attributePropertyValueReaderByEntity": {"implementedBy": {"lambda": {"arn": fn_arn}}}},
        propertyDefinitions={
            "Serial": {"dataType": {"type": "STRING"}, "isStoredExternally": True},
            "Label": {"dataType": {"type": "STRING"}, "defaultValue": {"stringValue": "stored-in-twin"}},
        },
    )
    ctx.on_cleanup(_teardown(
        lambda: (tm.delete_component_type(workspaceId=ws, componentTypeId=ct),
                 _until_gone(lambda: tm.get_component_type(workspaceId=ws, componentTypeId=ct), "component type")),
        "ResourceNotFoundException",
    ))
    _settled(lambda: tm.get_component_type(workspaceId=ws, componentTypeId=ct), "component type")

    entities = {}
    for kind in ("healthy", "broken"):
        eid = f"{ctx.unique_name('sim2real-twin-')}-{kind}"
        tm.create_entity(workspaceId=ws, entityId=eid, entityName=eid, components={"Gauge": {"componentTypeId": ct}})
        ctx.on_cleanup(_teardown(
            lambda e=eid: (tm.delete_entity(workspaceId=ws, entityId=e),
                           _until_gone(lambda: tm.get_entity(workspaceId=ws, entityId=e), "entity")),
            "ResourceNotFoundException",
        ))
        _settled(lambda e=eid: tm.get_entity(workspaceId=ws, entityId=e), f"{kind} entity")
        entities[kind] = eid
    healthy, broken = entities["healthy"], entities["broken"]

    served = tm.get_property_value(workspaceId=ws, entityId=healthy, componentName="Gauge",
                                   selectedProperties=["Serial"])["propertyValues"]
    assert set(served) == {"Serial"}, f"expected only Serial in propertyValues, got {sorted(served)!r}"
    assert served["Serial"]["propertyValue"] == {"stringValue": healthy[::-1]}, (
        f"expected the reader's value (the entity id reversed), got {served['Serial']['propertyValue']!r}"
    )
    ref = served["Serial"]["propertyReference"]
    assert (ref.get("entityId"), ref.get("componentName"), ref.get("propertyName")) == (healthy, "Gauge", "Serial"), (
        f"propertyReference does not name the healthy entity's Gauge.Serial: {ref!r}"
    )

    code, message, status = _refusal(lambda: tm.get_property_value(
        workspaceId=ws, entityId=broken, componentName="Gauge", selectedProperties=["Serial"]))
    assert (code, status) == ("ConnectorFailureException", 424), (
        f"expected ConnectorFailureException with HTTP 424 for the throwing reader, got {code!r} with {status!r}"
    )
    message = message or ""
    # The message embeds the reader's function ARN between fixed text.
    assert message.startswith("Lambda function arn:aws:lambda:"), (
        f"the refusal message does not open by naming a Lambda function ARN: {message!r}"
    )
    assert message.endswith(" throws exception. Please check your lambda logs for detailed information."), (
        f"the refusal message does not report the function as throwing: {message!r}"
    )
    assert f":function:{fn_name} " in message, f"the refusal message does not name the reader function: {message!r}"

    stored = tm.get_property_value(workspaceId=ws, entityId=broken, componentName="Gauge",
                                   selectedProperties=["Label"])["propertyValues"]
    assert stored["Label"]["propertyValue"] == {"stringValue": "stored-in-twin"}, (
        f"the broken entity's TwinMaker-stored Label should resolve to its default, got {stored['Label']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
