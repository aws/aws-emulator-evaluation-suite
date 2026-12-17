"""sole-module-version-deregister-by-version-id-rejected."""

from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sole-module-version-deregister-by-version-id-rejected"
GROUP = "registry"
SERVICES = ["cloudformation"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]


def _refusal(call):
    """``(code, message)`` of the error ``call()`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until(read, ok, what, limit_s=180.0):
    """Repeat ``read()`` until ``ok(value)``; raise with the last value at the limit."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: still {value!r} after {limit_s}s")
        time.sleep(2)


def _package(type_name: str) -> bytes:
    """A module package: its schema and one fragment declaring a wait condition handle."""
    fragment = {"AWSTemplateFormatVersion": "2010-09-09",
                "Resources": {"Marker": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}}
    schema = {"typeName": type_name, "description": "one marker handle",
              "properties": {"Resources": {"type": "object"}}, "additionalProperties": True}
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        zf.writestr("schema.json", json.dumps(schema))
        zf.writestr("fragments/marker.json", json.dumps(fragment))
    return out.getvalue()


def _bucket(ctx, s3) -> str:
    """A private bucket of the check's own, emptied and deleted at cleanup."""
    name = ctx.unique_name("sim2real-cfn-solever-").lower()
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=name, **placement)

    def _drop():
        try:
            listed = s3.list_objects_v2(Bucket=name).get("Contents", [])
            for obj in listed:
                s3.delete_object(Bucket=name, Key=obj["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": _LABEL})
    return name


def _versions(cfn, type_name: str, status: str) -> list[str]:
    """Version ids ListTypeVersions reports for the module under one deprecation status."""
    ids: list[str] = []
    kw = {"Type": "MODULE", "TypeName": type_name, "DeprecatedStatus": status}
    while True:
        page = cfn.list_type_versions(**kw)
        ids.extend(v["VersionId"] for v in page.get("TypeVersionSummaries", []))
        if not page.get("NextToken"):
            return sorted(ids)
        kw["NextToken"] = page["NextToken"]


def _describe_outcome(cfn, type_name: str) -> tuple:
    """``(DeprecatedStatus, None)`` while DescribeType answers, else ``(code, message)``."""
    try:
        return cfn.describe_type(Type="MODULE", TypeName=type_name)["DeprecatedStatus"], None
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A module registered once has one version, its default; DeregisterType naming that VersionId is
    refused and leaves the module live, while DeregisterType naming the module deregisters it whole.

    Reference: https://docs.aws.amazon.com/cloudformation-cli/latest/userguide/resource-type-register.html"""
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    type_name = f"Sim2real::Solever::{ctx.unique_name('M')[-20:].replace('-', '')}::MODULE"
    bucket = _bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="module.zip", Body=_package(type_name))

    def _deregister_module():
        try:
            cfn.deregister_type(Type="MODULE", TypeName=type_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TypeNotFoundException":
                raise

    ctx.on_cleanup(_deregister_module)
    token = cfn.register_type(Type="MODULE", TypeName=type_name,
                              SchemaHandlerPackage=f"s3://{bucket}/module.zip")["RegistrationToken"]
    assert re.fullmatch(r"[a-zA-Z0-9][-a-zA-Z0-9]{0,127}", token), (
        f"the RegistrationToken is not a token of the documented form ({len(token)} chars)")
    done = _until(lambda: cfn.describe_type_registration(RegistrationToken=token),
                  lambda r: r["ProgressStatus"] != "IN_PROGRESS", "module registration")
    assert done["ProgressStatus"] == "COMPLETE", f"registration ended {done!r}"
    arn_form = (rf"arn:aws:cloudformation:{re.escape(ctx.region)}:{ctx.account}:type/module/"
                rf"{re.escape(type_name.replace('::', '-'))}/(0000\d{{4}})")
    version = re.fullmatch(arn_form, done["TypeVersionArn"])
    assert version, f"the TypeVersionArn is not this module's version ARN: {done['TypeVersionArn']!r}"
    sole = version.group(1)

    described = cfn.describe_type(Type="MODULE", TypeName=type_name)
    assert (described["DeprecatedStatus"], described["DefaultVersionId"]) == ("LIVE", sole), (
        f"module after registration: {described['DeprecatedStatus']!r}, "
        f"default {described.get('DefaultVersionId')!r}")
    assert _versions(cfn, type_name, "LIVE") == [sole], (
        f"live versions after one registration: {_versions(cfn, type_name, 'LIVE')!r}")

    code, message = _refusal(lambda: cfn.deregister_type(Type="MODULE", TypeName=type_name,
                                                         VersionId=sole))
    assert code == "CFNRegistryException", f"deregistering the sole version by id answered {code!r}"
    # The message names the version and the module between these fixed parts.
    assert (message.startswith("Version '") and message.endswith("' instead.") and
            "' is the default version and cannot be deregistered. Deregister the resource type '"
            in message), f"deregistering the sole version by id answered {message!r}"

    after = cfn.describe_type(Type="MODULE", TypeName=type_name, VersionId=sole)
    assert after["DeprecatedStatus"] == "LIVE", f"the refused deregister changed the version: {after!r}"
    assert _versions(cfn, type_name, "LIVE") == [sole], (
        f"live versions after the refusal: {_versions(cfn, type_name, 'LIVE')!r}")

    cfn.deregister_type(Type="MODULE", TypeName=type_name)
    gone = _until(lambda: _describe_outcome(cfn, type_name), lambda r: r[0] != "LIVE",
                  "the module deregistered by name")
    assert gone[0] == "TypeNotFoundException" and gone[1].startswith("The type '") and (
        gone[1].endswith("' cannot be found.")), (
        f"describing the module deregistered by name answered {gone!r}")
    assert _versions(cfn, type_name, "LIVE") == [], (
        f"live versions after the whole module was deregistered: {_versions(cfn, type_name, 'LIVE')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
