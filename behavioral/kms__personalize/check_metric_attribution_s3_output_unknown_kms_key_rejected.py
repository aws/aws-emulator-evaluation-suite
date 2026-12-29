"""metric-attribution-s3-output-unknown-kms-key-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-attribution-s3-output-unknown-kms-key-rejected"
GROUP = "encryption"
SERVICES = ["kms", "personalize"]

_MISSING_KEY = "The KMS key used in the S3 bucket can not be found"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _until_status(read, want: str, budget_s: float, settled=lambda item: True) -> dict:
    """Poll ``read()`` until its status is ``want`` and ``settled(item)``; a failure or deadline raises."""
    deadline = time.monotonic() + budget_s
    while True:
        item = read()
        if item["status"] == want and settled(item):
            return item
        if "FAILED" in item["status"] or time.monotonic() > deadline:
            raise AssertionError(f"status {item['status']!r} while waiting for {want!r}")
        time.sleep(2)


def _until_gone(read, budget_s: float = 300.0) -> None:
    """Poll ``read()`` until Personalize answers ResourceNotFoundException."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _delete_and_wait(delete, read):
    """A cleanup deleting a Personalize resource, then waiting until it reads as not found."""

    def run_delete() -> None:
        _teardown(delete, "ResourceNotFoundException")()
        _until_gone(read)

    return run_delete


def _empty_then_delete_bucket(s3, bucket: str) -> None:
    """Remove every object in the check's own bucket, then the bucket."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _update_after_propagation(update):
    """Run ``update``, retrying while a new role or bucket policy has not yet reached Personalize."""
    attempt = 0
    while True:
        try:
            return update()
        except ClientError as exc:
            err = exc.response["Error"]
            waiting = err["Code"] == "InvalidInputException" and err.get(
                "Message", "").startswith("Insufficient privileges")
            attempt += 1
            if not waiting or attempt >= 8:
                raise
            time.sleep(min(2 ** attempt, 20))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A metric attribution's S3 output takes a KMS key that exists, encrypting what it writes with
    it, and UpdateMetricAttribution refuses a well-formed key ARN naming no key, keeping the key.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/API_UpdateMetricAttribution.html
    Reference: https://docs.aws.amazon.com/personalize/latest/dg/granting-personalize-key-access.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    per = ctx.client("personalize")

    key = kms.create_key(
        Description="sim2real-xsvc key for metric attribution reports",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_teardown(
        lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException"))
    key_arn = key["Arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key['KeyId'])}",
        key_arn), f"CreateKey returned an ARN of unexpected shape: {key_arn!r}"

    role_name = ctx.unique_name("sim2real-xsvc-pkms-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "personalize.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    bucket = ctx.unique_name("sim2real-xsvc-pkms-").lower()
    # us-east-1 is the one Region where S3 refuses a LocationConstraint.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda b=bucket: _empty_then_delete_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:aws:s3:::{bucket}"
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Sid": "PersonalizeWritesReports", "Effect": "Allow",
            "Principal": {"Service": "personalize.amazonaws.com"},
            "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
            "Resource": [bucket_arn, f"{bucket_arn}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}))

    iam.put_role_policy(RoleName=role_name, PolicyName="report-output", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
             "Resource": [bucket_arn, f"{bucket_arn}/*"]},
            {"Effect": "Allow",
             "Action": ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey", "kms:ListGrants"],
             "Resource": key_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="report-output"),
        "NoSuchEntity"))

    kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default", Policy=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Sid": "AccountAdministers", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "PersonalizeUsesKey", "Effect": "Allow",
             "Principal": {"Service": "personalize.amazonaws.com"},
             "Action": ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey",
                        "kms:CreateGrant", "kms:ListGrants"],
             "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}))

    group_arn = per.create_dataset_group(
        name=ctx.unique_name("sim2real-xsvc-pkms-"))["datasetGroupArn"]
    ctx.on_cleanup(_delete_and_wait(
        lambda a=group_arn: per.delete_dataset_group(datasetGroupArn=a),
        lambda a=group_arn: per.describe_dataset_group(datasetGroupArn=a)))
    _until_status(lambda: per.describe_dataset_group(datasetGroupArn=group_arn)["datasetGroup"],
                  "ACTIVE", 300)

    fields = [{"name": "USER_ID", "type": "string"}, {"name": "ITEM_ID", "type": "string"},
              {"name": "EVENT_TYPE", "type": "string"}, {"name": "TIMESTAMP", "type": "long"}]
    schema_arn = per.create_schema(
        name=ctx.unique_name("sim2real-xsvc-pkms-"),
        schema=json.dumps({"type": "record", "name": "Interactions",
                           "namespace": "com.amazonaws.personalize.schema",
                           "fields": fields, "version": "1.0"}))["schemaArn"]
    ctx.on_cleanup(_teardown(lambda a=schema_arn: per.delete_schema(schemaArn=a),
                             "ResourceNotFoundException"))
    dataset_arn = per.create_dataset(
        name=ctx.unique_name("sim2real-xsvc-pkms-"), datasetGroupArn=group_arn,
        schemaArn=schema_arn, datasetType="Interactions")["datasetArn"]
    ctx.on_cleanup(_delete_and_wait(
        lambda a=dataset_arn: per.delete_dataset(datasetArn=a),
        lambda a=dataset_arn: per.describe_dataset(datasetArn=a)))
    _until_status(lambda: per.describe_dataset(datasetArn=dataset_arn)["dataset"], "ACTIVE", 300)

    attribution_name = ctx.unique_name("sim2real-xsvc-pkms-")
    attribution_arn = per.create_metric_attribution(
        name=attribution_name, datasetGroupArn=group_arn,
        metrics=[{"eventType": "purchase", "metricName": "purchases",
                  "expression": "SAMPLECOUNT()"}],
        metricsOutputConfig={"roleArn": role_arn})["metricAttributionArn"]
    ctx.on_cleanup(_delete_and_wait(
        lambda a=attribution_arn: per.delete_metric_attribution(metricAttributionArn=a),
        lambda a=attribution_arn: per.describe_metric_attribution(metricAttributionArn=a)))
    assert attribution_arn.endswith(f":metric-attribution/{attribution_name}"), (
        f"CreateMetricAttribution returned an ARN of unexpected shape: {attribution_arn!r}")

    def describe() -> dict:
        return per.describe_metric_attribution(
            metricAttributionArn=attribution_arn)["metricAttribution"]

    _until_status(describe, "ACTIVE", 600)

    prefix = "reports/"
    path = f"s3://{bucket}/{prefix}"
    with_key = {"roleArn": role_arn, "s3DataDestination": {"path": path, "kmsKeyArn": key_arn}}
    updated = _update_after_propagation(lambda: per.update_metric_attribution(
        metricAttributionArn=attribution_arn, metricsOutputConfig=with_key))
    assert updated["metricAttributionArn"] == attribution_arn, (
        f"UpdateMetricAttribution answered for another ARN: {updated['metricAttributionArn']!r}")
    after_good = _until_status(describe, "ACTIVE", 600,
                               lambda item: item.get("metricsOutputConfig") == with_key)
    assert after_good.get("metricsOutputConfig") == with_key, (
        f"the S3 destination read back as {after_good.get('metricsOutputConfig')!r}, "
        f"expected path {path!r} with the check's own key")

    written = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix) for o in page.get("Contents", [])]
    assert written, f"Personalize wrote nothing under {path!r} when it took the destination"
    for obj_key in written:
        head = s3.head_object(Bucket=bucket, Key=obj_key)
        assert head.get("ServerSideEncryption") == "aws:kms", (
            f"{obj_key!r} is stored with {head.get('ServerSideEncryption')!r}, not aws:kms")
        assert head.get("SSEKMSKeyId") == key_arn, (
            f"{obj_key!r} is encrypted under another key ({head.get('SSEKMSKeyId')!r})")

    missing_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:key/{uuid.uuid4()}"
    got = _refusal(lambda: per.update_metric_attribution(
        metricAttributionArn=attribution_arn, metricsOutputConfig={
            "roleArn": role_arn, "s3DataDestination": {"path": path, "kmsKeyArn": missing_arn}}))
    assert got == ("InvalidInputException", _MISSING_KEY), (
        f"a key ARN naming no key was refused with {got!r}")

    kept = _until_status(describe, "ACTIVE", 600)
    assert kept.get("metricsOutputConfig") == with_key, (
        f"after the refused update the destination reads {kept.get('metricsOutputConfig')!r}, "
        "expected it to still name the check's own key")
    assert kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"] == "Enabled", (
        "the key Personalize was given is no longer Enabled")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
