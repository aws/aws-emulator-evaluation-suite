"""register-type-module-keeps-schema-but-drops-role-and-logging-settings."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-type-module-keeps-schema-but-drops-role-and-logging-settings"
GROUP = "registry"
SERVICES = ["cloudformation"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "resources.cloudformation.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _package(type_name: str) -> bytes:
    """A module package: its schema naming the module, and one fragment declaring a single handle."""
    fragment = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": "one placeholder handle",
        "Resources": {"Slot": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
    }
    schema = {
        "typeName": type_name,
        "description": "A module declaring one wait-condition handle",
        "properties": {
            "Resources": {"type": "object", "properties": {
                "Slot": {"type": "object", "properties": {"Type": {"type": "string"}}},
            }},
        },
        "additionalProperties": True,
    }
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("schema.json", json.dumps(schema))
        archive.writestr("fragments/slot.json", json.dumps(fragment))
    return out.getvalue()


def _resource_package(type_name: str) -> bytes:
    """A resource package: a schema with all five handlers and a stub Python handler it never runs."""
    schema = {
        "typeName": type_name,
        "description": "A probe resource whose handlers are never invoked",
        "properties": {"ProbeId": {"type": "string"}, "Note": {"type": "string"}},
        "additionalProperties": False,
        "readOnlyProperties": ["/properties/ProbeId"],
        "primaryIdentifier": ["/properties/ProbeId"],
        "handlers": {verb: {"permissions": []} for verb in ("create", "read", "update", "delete", "list")},
    }
    handler = io.BytesIO()
    with zipfile.ZipFile(handler, "w", zipfile.ZIP_DEFLATED) as inner:
        inner.writestr("probe.py", "def handle(event, context):\n"
                                   "    return {'status': 'FAILED', 'errorCode': 'InvalidRequest'}\n")
    project = {
        "artifact_type": "RESOURCE", "typeName": type_name, "language": "python312",
        "runtime": "python3.12", "entrypoint": "probe.handle", "testEntrypoint": "probe.handle",
        "settings": {"protocolVersion": "2.0.0"},
    }
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("schema.json", json.dumps(schema))
        archive.writestr(".rpdk-config", json.dumps(project))
        archive.writestr("ResourceProvider.zip", handler.getvalue())
    return out.getvalue()


def _empty_bucket(s3, bucket: str) -> None:
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for obj in listed:
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName="write-logs")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _registration(ctx, cfn, token: str) -> dict:
    """Poll DescribeTypeRegistration to COMPLETE or FAILED, within what the check has left."""
    left = ctx.time_left()
    budget_s = 420.0 if left is None else max(30.0, min(420.0, left - 60.0))
    deadline, pause = time.monotonic() + budget_s, 2.0
    while True:
        described = cfn.describe_type_registration(RegistrationToken=token)
        if described["ProgressStatus"] in ("COMPLETE", "FAILED"):
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"registration still {described['ProgressStatus']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A module registered with an execution role and logging configuration reads back from DescribeType
    as its default version with the package's schema and description, and with neither setting, which
    a resource type registered with the same two settings returns as given."""
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    base = ctx.unique_name("sim2real-regmod-")
    stem = re.sub(r'[^A-Za-z0-9]', '', base)[-40:]
    type_name = f"Sim2real::{stem}::Slot::MODULE"
    resource_name = f"Sim2real::{stem}::Probe"

    bucket = base.lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _empty_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="module.zip", Body=_package(type_name))
    s3.put_object(Bucket=bucket, Key="resource.zip", Body=_resource_package(resource_name))

    log_group = f"/sim2real/{base}"
    logs.create_log_group(logGroupName=log_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=log_group),
                             "ResourceNotFoundException"))

    role_arn = iam.create_role(
        RoleName=base, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, base))
    partition = role_arn.split(":")[1]
    log_group_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{log_group}"
    iam.put_role_policy(RoleName=base, PolicyName="write-logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
            "Resource": [log_group_arn, f"{log_group_arn}:*"],
        }],
    }))

    logging = {"LogRoleArn": role_arn, "LogGroupName": log_group}
    token = cfn.register_type(
        Type="MODULE", TypeName=type_name, SchemaHandlerPackage=f"s3://{bucket}/module.zip",
        ExecutionRoleArn=role_arn, LoggingConfig=logging,
    )["RegistrationToken"]
    ctx.on_cleanup(_teardown(lambda: cfn.deregister_type(Type="MODULE", TypeName=type_name),
                             "TypeNotFoundException"))

    registered = _registration(ctx, cfn, token)
    assert registered["ProgressStatus"] == "COMPLETE", (
        f"the module registration ended {registered['ProgressStatus']!r}, not COMPLETE"
    )

    described = cfn.describe_type(Type="MODULE", TypeName=type_name)
    assert described["Type"] == "MODULE", f"DescribeType returned Type {described.get('Type')!r}"
    assert described["TypeName"] == type_name, f"DescribeType returned TypeName {described.get('TypeName')!r}"
    # A versionless DescribeType reads the default version, which the first registration becomes.
    assert described["Arn"] == registered["TypeVersionArn"], (
        "DescribeType names an Arn other than the TypeVersionArn the registration reported"
    )
    assert described.get("IsDefaultVersion") is True, (
        f"the only registered version reports IsDefaultVersion {described.get('IsDefaultVersion')!r}"
    )
    schema = json.loads(described["Schema"])
    assert schema.get("typeName") == type_name, f"the registered schema names {schema.get('typeName')!r}"
    assert described.get("Description") == "A module declaring one wait-condition handle", (
        f"DescribeType returned Description {described.get('Description')!r}, not the package schema's"
    )
    # A module runs no handlers, so the role and logging settings it was registered with are not kept.
    assert "ExecutionRoleArn" not in described, "DescribeType reports an ExecutionRoleArn for a module"
    assert "LoggingConfig" not in described, (
        f"DescribeType reports LoggingConfig {sorted(described['LoggingConfig'])!r} for a module"
    )

    # Control: a resource type registered with the same settings reads both back as given.
    token = cfn.register_type(
        Type="RESOURCE", TypeName=resource_name, SchemaHandlerPackage=f"s3://{bucket}/resource.zip",
        ExecutionRoleArn=role_arn, LoggingConfig=logging,
    )["RegistrationToken"]
    ctx.on_cleanup(_teardown(lambda: cfn.deregister_type(Type="RESOURCE", TypeName=resource_name),
                             "TypeNotFoundException"))
    registered = _registration(ctx, cfn, token)
    assert registered["ProgressStatus"] == "COMPLETE", (
        f"the resource registration ended {registered['ProgressStatus']!r}, not COMPLETE"
    )
    control = cfn.describe_type(Type="RESOURCE", TypeName=resource_name)
    assert control.get("ExecutionRoleArn") == role_arn, (
        "DescribeType of the resource type does not return the ExecutionRoleArn it was registered with"
    )
    assert control.get("LoggingConfig") == logging, (
        f"DescribeType of the resource type returned LoggingConfig {control.get('LoggingConfig')!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
