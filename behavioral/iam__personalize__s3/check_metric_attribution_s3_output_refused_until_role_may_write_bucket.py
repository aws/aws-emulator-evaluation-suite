"""metric-attribution-s3-output-refused-until-role-may-write-bucket."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-attribution-s3-output-refused-until-role-may-write-bucket"
GROUP = "permission-chain"
SERVICES = ["iam", "personalize", "s3"]

_NO_ACCESS = (
    "Insufficient privileges for writing data in S3. "
    "Please ensure that the supplied role is configured correctly."
)
_INTERACTIONS_SCHEMA = json.dumps({
    "type": "record", "name": "Interactions",
    "namespace": "com.amazonaws.personalize.schema", "version": "1.0",
    "fields": [
        {"name": "USER_ID", "type": "string"},
        {"name": "ITEM_ID", "type": "string"},
        {"name": "EVENT_TYPE", "type": "string"},
        {"name": "TIMESTAMP", "type": "long"},
    ],
})


def _left(ctx, cap: float) -> float:
    """``cap`` seconds, or less when the check's own budget is nearly spent."""
    remaining = ctx.time_left()
    remaining = 900.0 if remaining is None else remaining
    return max(5.0, min(cap, remaining - 60.0))


def _gone_ok(undo, *missing: str):
    """A cleanup calling ``undo``; only the named not-found codes count as already done."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; acceptance is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _await_status(read, target: str, budget_s: float) -> dict:
    """Read until ``status`` is ``target``; a FAILED status or the deadline raises."""
    stop = time.monotonic() + budget_s
    while True:
        item = read()
        if item["status"] == target:
            return item
        if "FAILED" in item["status"] or time.monotonic() > stop:
            raise AssertionError(f"reached {item['status']!r} while waiting for {target!r}")
        time.sleep(2)


def _drop_personalize(delete, read, budget_s: float = 300.0):
    """A cleanup deleting one Personalize resource and reading until it answers not-found."""

    def go() -> None:
        _gone_ok(delete, "ResourceNotFoundException")()
        stop = time.monotonic() + budget_s
        while True:
            try:
                read()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > stop:
                raise AssertionError(f"still readable {budget_s:.0f}s after its delete")
            time.sleep(2)

    return go


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object in the check's own bucket, then the bucket."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _keys_under(s3, bucket: str, prefix: str) -> list[str]:
    return [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix) for o in page.get("Contents", [])]


def _first_objects(s3, bucket: str, prefix: str, budget_s: float) -> list[str]:
    """Keys under ``prefix`` as soon as there is one; still none at the deadline raises."""
    stop = time.monotonic() + budget_s
    while True:
        keys = _keys_under(s3, bucket, prefix)
        if keys:
            return keys
        if time.monotonic() > stop:
            raise AssertionError(f"nothing was written under s3://{bucket}/{prefix}")
        time.sleep(2)


def _attributions_named(pz, group_arn: str, name: str) -> list[dict]:
    found, token = [], None
    while True:
        page = pz.list_metric_attributions(
            datasetGroupArn=group_arn, **({"nextToken": token} if token else {}))
        found += [m for m in page.get("metricAttributions", []) if m["name"] == name]
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A metric attribution publishing to S3 is refused while its role may not touch the bucket,
    and the same request is accepted once the role's inline policy grants it, after which an
    object Personalize writes appears under the configured S3 path and none appears outside it.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/granting-personalize-s3-access.html
    Reference: https://docs.aws.amazon.com/personalize/latest/dg/creating-metric-attribution.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    pz = ctx.client("personalize")
    tag = [{"tagKey": "sim2real", "tagValue": CHECK}]

    bucket = ctx.unique_name("sim2real-xsvc-maout-").lower()
    # S3 refuses a LocationConstraint naming us-east-1.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:aws:s3:::{bucket}"
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Sid": "ServiceWritesReports", "Effect": "Allow",
            "Principal": {"Service": "personalize.amazonaws.com"},
            "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
            "Resource": [bucket_arn, f"{bucket_arn}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}))

    role_name = ctx.unique_name("sim2real-xsvc-maout-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "personalize.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}",
                        role_arn), f"CreateRole answered an ARN of unexpected form: {role_arn!r}"
    iam.put_role_policy(RoleName=role_name, PolicyName="metrics", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"}]}))
    ctx.on_cleanup(_gone_ok(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="metrics"),
        "NoSuchEntity"))

    group_name = ctx.unique_name("sim2real-xsvc-maout-")
    group_arn = pz.create_dataset_group(name=group_name, tags=tag)["datasetGroupArn"]
    ctx.on_cleanup(_drop_personalize(
        lambda a=group_arn: pz.delete_dataset_group(datasetGroupArn=a),
        lambda a=group_arn: pz.describe_dataset_group(datasetGroupArn=a)))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:personalize:{ctx.region}:{ctx.account}:"
        rf"dataset-group/{re.escape(group_name)}", group_arn), (
        f"CreateDatasetGroup answered {group_arn!r}")
    _await_status(lambda: pz.describe_dataset_group(datasetGroupArn=group_arn)["datasetGroup"],
                  "ACTIVE", _left(ctx, 300))

    schema_name = ctx.unique_name("sim2real-xsvc-maout-")
    schema_arn = pz.create_schema(name=schema_name, schema=_INTERACTIONS_SCHEMA)["schemaArn"]
    ctx.on_cleanup(_gone_ok(lambda a=schema_arn: pz.delete_schema(schemaArn=a),
                            "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:personalize:{ctx.region}:{ctx.account}:schema/{re.escape(schema_name)}",
        schema_arn), f"CreateSchema answered {schema_arn!r}"
    dataset_arn = pz.create_dataset(
        name=ctx.unique_name("sim2real-xsvc-maout-"), datasetGroupArn=group_arn,
        schemaArn=schema_arn, datasetType="Interactions", tags=tag)["datasetArn"]
    ctx.on_cleanup(_drop_personalize(
        lambda a=dataset_arn: pz.delete_dataset(datasetArn=a),
        lambda a=dataset_arn: pz.describe_dataset(datasetArn=a)))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:personalize:{ctx.region}:{ctx.account}:dataset/"
        rf"{re.escape(group_name)}/INTERACTIONS", dataset_arn), (
        f"CreateDataset answered {dataset_arn!r}")
    _await_status(lambda: pz.describe_dataset(datasetArn=dataset_arn)["dataset"],
                  "ACTIVE", _left(ctx, 300))

    name = ctx.unique_name("sim2real-xsvc-maout-")
    prefix = "attribution/"
    output = {"roleArn": role_arn, "s3DataDestination": {"path": f"s3://{bucket}/{prefix}"}}
    metrics = [{"eventType": "click", "metricName": "clicks", "expression": "SAMPLECOUNT()"}]
    attribution_arn = (
        group_arn.split(":dataset-group/")[0] + f":metric-attribution/{name}")
    # Registered before the first request, so an accepted one is still deleted.
    ctx.on_cleanup(_drop_personalize(
        lambda a=attribution_arn: pz.delete_metric_attribution(metricAttributionArn=a),
        lambda a=attribution_arn: pz.describe_metric_attribution(metricAttributionArn=a)))

    def create() -> dict:
        return pz.create_metric_attribution(
            name=name, datasetGroupArn=group_arn, metrics=metrics, metricsOutputConfig=output)

    got = _refused(create)
    assert got == ("InvalidInputException", _NO_ACCESS), (
        f"a role with no S3 permission was refused with {got!r}")
    listed = _attributions_named(pz, group_arn, name)
    assert listed == [], f"the refused request still left an attribution: {listed!r}"
    written = _keys_under(s3, bucket, "")
    assert written == [], f"the refused request still wrote to the bucket: {written!r}"

    iam.put_role_policy(RoleName=role_name, PolicyName="bucket-output", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
            "Resource": [bucket_arn, f"{bucket_arn}/*"]}]}))
    ctx.on_cleanup(_gone_ok(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="bucket-output"),
        "NoSuchEntity"))

    created = None
    for attempt in range(1, 9):
        try:
            created = create()
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # The new inline policy is refused with this message until IAM propagates it.
            if (err["Code"], err.get("Message")) != ("InvalidInputException", _NO_ACCESS) or (
                    attempt == 8):
                raise
            time.sleep(min(2 ** attempt, 30))
    assert created["metricAttributionArn"] == attribution_arn, (
        f"CreateMetricAttribution answered {created['metricAttributionArn']!r}, "
        f"expected {attribution_arn!r}")

    active = _await_status(
        lambda: pz.describe_metric_attribution(
            metricAttributionArn=attribution_arn)["metricAttribution"],
        "ACTIVE", _left(ctx, 600))
    assert active.get("metricsOutputConfig") == output, (
        f"the attribution reads its output back as {active.get('metricsOutputConfig')!r}")
    assert active.get("datasetGroupArn") == group_arn, (
        f"the attribution names dataset group {active.get('datasetGroupArn')!r}")

    # The first non-empty listing covers the whole bucket, so an early write outside the path
    # is seen; a later write is not graded.
    written = _first_objects(s3, bucket, "", _left(ctx, 120))
    assert all(k.startswith(prefix) for k in written), (
        f"objects outside s3://{bucket}/{prefix}: {written!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
