"""metric-attribution-destination-in-missing-bucket-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-attribution-destination-in-missing-bucket-rejected"
GROUP = "validation"
SERVICES = ["personalize", "s3"]

_PRIVILEGES = "Insufficient privileges for writing data in S3."
_NO_BUCKET = "The specified bucket does not exist."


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


def _refused_with(fn) -> tuple[str, str]:
    """The (code, message) AWS answers ``fn`` with; an accepted call raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the destination change was accepted: {answer!r}")


def _status_until(read, want: str, budget_s: float, match=lambda item: True) -> dict:
    """Read until the status is ``want`` and ``match`` holds; a failed status or the deadline raises."""
    deadline = time.monotonic() + budget_s
    while True:
        item = read()
        if item["status"] == want and match(item):
            return item
        if "FAILED" in item["status"] or time.monotonic() > deadline:
            raise AssertionError(f"status {item['status']!r} while waiting for {want!r}: {item!r}")
        time.sleep(2)


def _gone_then_return(delete, read, budget_s: float = 300.0):
    """A cleanup deleting a Personalize resource and waiting until reading it is not found."""

    def run_delete() -> None:
        _teardown(delete, "ResourceNotFoundException")()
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

    return run_delete


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object in the check's bucket, then the bucket itself."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _while_privileges_settle(call, *messages: str):
    """Run ``call``, retrying a bounded number of times while it is refused with one of ``messages``."""
    for attempt in range(1, 9):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or err.get("Message") not in messages or (
                    attempt == 8):
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _keys(s3, bucket: str, prefix: str) -> list[str]:
    return [item["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix) for item in page.get("Contents", [])]


def _personalize_may_write(bucket: str) -> str:
    arn = f"arn:aws:s3:::{bucket}"
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "PersonalizeReports", "Effect": "Allow",
        "Principal": {"Service": "personalize.amazonaws.com"},
        "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
        "Resource": [arn, f"{arn}/*"]}]})


def _shaped(value: str, pattern: str) -> str:
    """``value`` when it matches ``pattern`` in full; otherwise the check fails on its shape."""
    assert re.fullmatch(pattern, value), f"{value!r} does not have the shape {pattern}"
    return value


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateMetricAttribution refuses an S3 destination in a bucket that does not exist
    (InvalidInputException), keeps the old destination, and takes the identical one once the
    bucket is created with a policy admitting Personalize.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/API_UpdateMetricAttribution.html
    Reference: https://docs.aws.amazon.com/personalize/latest/dg/granting-personalize-s3-access.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    pz = ctx.client("personalize")
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}

    first = ctx.unique_name("sim2real-xsvc-pzmb-").lower()
    s3.create_bucket(Bucket=first, **placement)
    ctx.on_cleanup(lambda b=first: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=first, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=first, Policy=_personalize_may_write(first))

    # Not created yet. Its delete is registered now, ahead of the attribution's, so that the
    # bucket outlives every attribution that may write to it; it tolerates NoSuchBucket.
    second = ctx.unique_name("sim2real-xsvc-pzmb-").lower()
    ctx.on_cleanup(lambda b=second: _drop_bucket(s3, b))

    role_name = ctx.unique_name("sim2real-xsvc-pzmb-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "personalize.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    arn_head = rf"arn:[^:]+:personalize:{re.escape(ctx.region)}:{ctx.account}"
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    _shaped(role_arn, rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}")
    granted = [f"arn:aws:s3:::{b}{suffix}" for b in (first, second) for suffix in ("", "/*")]
    iam.put_role_policy(RoleName=role_name, PolicyName="reports", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
             "Resource": granted}]}))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="reports"),
        "NoSuchEntity"))

    group_name = ctx.unique_name("sim2real-xsvc-pzmb-")
    group_arn = pz.create_dataset_group(name=group_name)["datasetGroupArn"]
    ctx.on_cleanup(_gone_then_return(
        lambda a=group_arn: pz.delete_dataset_group(datasetGroupArn=a),
        lambda a=group_arn: pz.describe_dataset_group(datasetGroupArn=a)))
    _shaped(group_arn, rf"{arn_head}:dataset-group/{re.escape(group_name)}")
    _status_until(lambda: pz.describe_dataset_group(datasetGroupArn=group_arn)["datasetGroup"],
                  "ACTIVE", 300)
    schema_name = ctx.unique_name("sim2real-xsvc-pzmb-")
    schema_arn = pz.create_schema(
        name=schema_name,
        schema=json.dumps({"type": "record", "name": "Interactions",
                           "namespace": "com.amazonaws.personalize.schema", "version": "1.0",
                           "fields": [{"name": "USER_ID", "type": "string"},
                                      {"name": "ITEM_ID", "type": "string"},
                                      {"name": "EVENT_TYPE", "type": "string"},
                                      {"name": "TIMESTAMP", "type": "long"}]}))["schemaArn"]
    ctx.on_cleanup(_teardown(lambda a=schema_arn: pz.delete_schema(schemaArn=a),
                             "ResourceNotFoundException"))
    _shaped(schema_arn, rf"{arn_head}:schema/{re.escape(schema_name)}")
    dataset_arn = pz.create_dataset(
        name=ctx.unique_name("sim2real-xsvc-pzmb-"), datasetGroupArn=group_arn,
        schemaArn=schema_arn, datasetType="Interactions")["datasetArn"]
    ctx.on_cleanup(_gone_then_return(
        lambda a=dataset_arn: pz.delete_dataset(datasetArn=a),
        lambda a=dataset_arn: pz.describe_dataset(datasetArn=a)))
    _shaped(dataset_arn, rf"{arn_head}:dataset/{re.escape(group_name)}/INTERACTIONS")
    _status_until(lambda: pz.describe_dataset(datasetArn=dataset_arn)["dataset"], "ACTIVE", 300)

    role_message = f"{_PRIVILEGES} Please ensure that the supplied role is configured correctly."
    start = {"roleArn": role_arn, "s3DataDestination": {"path": f"s3://{first}/reports/"}}
    attribution_name = ctx.unique_name("sim2real-xsvc-pzmb-")
    attribution_arn = _while_privileges_settle(lambda: pz.create_metric_attribution(
        name=attribution_name, datasetGroupArn=group_arn,
        metrics=[{"eventType": "click", "metricName": "clicks", "expression": "SAMPLECOUNT()"}],
        metricsOutputConfig=start), role_message)["metricAttributionArn"]
    ctx.on_cleanup(_gone_then_return(
        lambda a=attribution_arn: pz.delete_metric_attribution(metricAttributionArn=a),
        lambda a=attribution_arn: pz.describe_metric_attribution(metricAttributionArn=a)))
    _shaped(attribution_arn, rf"{arn_head}:metric-attribution/{re.escape(attribution_name)}")

    def describe() -> dict:
        return pz.describe_metric_attribution(metricAttributionArn=attribution_arn)["metricAttribution"]

    held = _status_until(describe, "ACTIVE", 600)
    assert held.get("metricsOutputConfig") == start, (
        f"the destination reads {held.get('metricsOutputConfig')!r}, expected {start!r}")

    moved = {"roleArn": role_arn, "s3DataDestination": {"path": f"s3://{second}/reports/"}}
    got = _refused_with(lambda: pz.update_metric_attribution(
        metricAttributionArn=attribution_arn, metricsOutputConfig=moved))
    assert got == ("InvalidInputException", _NO_BUCKET), (
        f"a destination in a bucket that does not exist was refused with {got!r}")

    kept = _status_until(describe, "ACTIVE", 600)
    assert kept.get("metricsOutputConfig") == start, (
        f"after the refused update the destination reads {kept.get('metricsOutputConfig')!r}, "
        f"expected it to stay {start!r}")
    try:
        s3.head_bucket(Bucket=second)
    except ClientError as exc:
        absent = exc.response["Error"]["Code"]
    else:
        raise AssertionError("the refused destination bucket exists before the check creates it")
    assert absent == "404", f"HeadBucket on the never-created bucket answered {absent!r}"

    s3.create_bucket(Bucket=second, **placement)
    s3.put_bucket_tagging(Bucket=second, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=second, Policy=_personalize_may_write(second))
    policy_message = f"{_PRIVILEGES} Please fix bucket policy on {second}."
    answer = _while_privileges_settle(lambda: pz.update_metric_attribution(
        metricAttributionArn=attribution_arn, metricsOutputConfig=moved), _NO_BUCKET, policy_message)
    assert answer["metricAttributionArn"] == attribution_arn, (
        f"UpdateMetricAttribution answered for another attribution: {answer!r}")
    now = _status_until(describe, "ACTIVE", 600,
                        lambda item: item.get("metricsOutputConfig") == moved)
    assert now["metricsOutputConfig"] == moved, (
        f"the destination reads {now['metricsOutputConfig']!r}, expected {moved!r}")
    written = _keys(s3, second, "reports/")
    assert written, "Personalize wrote nothing under the destination prefix it accepted"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
