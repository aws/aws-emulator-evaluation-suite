"""list-types-summary-agrees-with-describe-type-for-a-private-module."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-types-summary-agrees-with-describe-type-for-a-private-module"
GROUP = "relation"
SERVICES = ["cloudformation"]

_SHARED = ("DefaultVersionId", "Description", "IsActivated", "LastUpdated", "LatestPublicVersion",
           "OriginalTypeName", "PublicVersionNumber", "PublisherId", "Type", "TypeName")


def _package(type_name: str, blurb: str) -> bytes:
    """A module package: schema.json plus the template fragment it expands to."""
    fragment = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": blurb,
        "Resources": {"Handle": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
    }
    schema = {
        "typeName": type_name,
        "description": blurb,
        "properties": {"Resources": {"type": "object"}},
        "additionalProperties": True,
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("schema.json", json.dumps(schema))
        zf.writestr("fragments/fragment.json", json.dumps(fragment))
    return buf.getvalue()


def _empty_bucket_and_drop(s3, bucket):
    try:
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _deregister(cfn, type_name):
    try:
        cfn.deregister_type(Type="MODULE", TypeName=type_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TypeNotFoundException":
            raise


def _await(probe, done, ctx, what):
    budget = min(300.0, max(30.0, (ctx.time_left() or 300.0) - 60.0))
    deadline = time.monotonic() + budget
    while True:
        got = probe()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget:.0f}s; last answer {got!r}")
        time.sleep(2)


def _summaries(cfn, prefix):
    out, token = [], None
    for _ in range(100):
        req = {"Visibility": "PRIVATE", "Type": "MODULE", "Filters": {"TypeNamePrefix": prefix}}
        if token:
            req["NextToken"] = token
        resp = cfn.list_types(**req)
        out.extend(resp["TypeSummaries"])
        token = resp.get("NextToken")
        if not token:
            return out
    raise AssertionError("ListTypes kept issuing NextToken past 100 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For a module the caller registered, its ListTypes summary and DescribeType agree on every
    member both carry, and both report the registered name, version and description.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    tag = uuid.uuid4().hex[:10]
    namespace, service = f"Spx{tag}", f"Rel{tag}"
    type_name = f"{namespace}::{service}::Marker::MODULE"
    blurb = f"marker module {tag}"

    bucket = ctx.unique_name("sim2real-ltmod-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_bucket_and_drop(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="module.zip", Body=_package(type_name, blurb))
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "resources.cloudformation.amazonaws.com"},
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/module.zip",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))

    token = cfn.register_type(
        Type="MODULE", TypeName=type_name, SchemaHandlerPackage=f"s3://{bucket}/module.zip",
    )["RegistrationToken"]
    ctx.on_cleanup(lambda: _deregister(cfn, type_name))
    reg = _await(lambda: cfn.describe_type_registration(RegistrationToken=token),
                 lambda r: r["ProgressStatus"] in ("COMPLETE", "FAILED"), ctx, "registration end")
    assert reg["ProgressStatus"] == "COMPLETE", f"module registration ended {reg['ProgressStatus']!r}"
    version = reg["TypeVersionArn"].rsplit("/", 1)[-1]

    listed = _await(lambda: [s for s in _summaries(cfn, f"{namespace}::{service}::")
                             if s["TypeName"] == type_name],
                    bool, ctx, "the module in ListTypes")
    assert len(listed) == 1, f"ListTypes returned {len(listed)} summaries for the module"
    summary = listed[0]
    described = cfn.describe_type(Type="MODULE", TypeName=type_name)

    differ = {k: (summary.get(k), described.get(k)) for k in _SHARED if summary.get(k) != described.get(k)}
    assert differ == {}, f"ListTypes and DescribeType disagree on (summary, describe): {differ!r}"
    # DescribeType without VersionId answers the default version's ARN under the type's ARN.
    assert summary["TypeArn"] == reg["TypeArn"], "the summary's TypeArn is not the registered type ARN"
    assert described["Arn"] == f"{summary['TypeArn']}/{version}", (
        f"DescribeType's Arn is not the summary's TypeArn followed by /{version}"
    )
    assert described["Arn"] == reg["TypeVersionArn"], "DescribeType's Arn is not the registered version ARN"
    assert (summary["Type"], summary["TypeName"]) == ("MODULE", type_name), (
        f"summary names {(summary['Type'], summary['TypeName'])!r}"
    )
    assert summary["DefaultVersionId"] == version, (
        f"DefaultVersionId {summary['DefaultVersionId']!r}, registration made {version!r}"
    )
    assert summary["Description"] == blurb, f"Description {summary['Description']!r}, schema had {blurb!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
