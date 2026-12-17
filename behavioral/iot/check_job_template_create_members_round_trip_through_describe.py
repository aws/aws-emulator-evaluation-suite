"""job-template-create-members-round-trip-through-describe."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "job-template-create-members-round-trip-through-describe"
GROUP = "job-template"
SERVICES = ["iot"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_PAYLOAD = json.dumps({"operation": "rotate-logs", "keepDays": 3})


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, s3, bucket: str) -> None:
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)


def _make_reader_role(ctx, iam, role: str, bucket: str, key: str) -> str:
    """A role IoT assumes to presign the job document's object; it can read that object only."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "iot.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    read = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/{key}",
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-job-object", PolicyDocument=json.dumps(read))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="read-job-object"), "NoSuchEntity"
    ))
    return arn


_S3_NOT_YET = "Cannot access S3 with the given access key id"


def _create_template(iot, role_arn: str, **kwargs) -> None:
    """CreateJobTemplate, retried only on the two refusals a just-created bucket or role answers."""
    settling_messages = (_S3_NOT_YET, f"Permission denied when attempting to assume role {role_arn}.")
    for attempt in range(8):
        try:
            iot.create_job_template(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            settling = err["Code"] == "InvalidRequestException" and err["Message"] in settling_messages
            if not settling or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A template given a document, description, presigned URL role, rollout, abort, timeout,
    TIMED_OUT and FAILED retry criteria and a maintenance window, and a second given only a
    documentSource and description, each read back from DescribeJobTemplate as given.
    """
    iot = ctx.client("iot")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-jobtpl-")
    key = "docs/rotate.json"
    _make_bucket(ctx, s3, bucket)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})
    s3.put_object(Bucket=bucket, Key=key, Body=_PAYLOAD.encode(), ContentType="application/json")

    role_arn = _make_reader_role(ctx, iam, ctx.unique_name("sim2real-jobtpl-"), bucket, key)

    document = json.dumps({
        "operation": "rotate-logs",
        "source": f"${{aws:iot:s3-presigned-url:https://s3.amazonaws.com/{bucket}/{key}}}",
    })
    configured = {
        "description": "rotate device logs nightly",
        "presignedUrlConfig": {"roleArn": role_arn, "expiresInSec": 900},
        "jobExecutionsRolloutConfig": {
            "maximumPerMinute": 40,
            "exponentialRate": {
                "baseRatePerMinute": 5,
                "incrementFactor": 1.5,
                "rateIncreaseCriteria": {"numberOfNotifiedThings": 3},
            },
        },
        "abortConfig": {"criteriaList": [{
            "failureType": "FAILED",
            "action": "CANCEL",
            "thresholdPercentage": 25.0,
            "minNumberOfExecutedThings": 4,
        }]},
        "timeoutConfig": {"inProgressTimeoutInMinutes": 30},
        "jobExecutionsRetryConfig": {"criteriaList": [
            {"failureType": "TIMED_OUT", "numberOfRetries": 2},
            {"failureType": "FAILED", "numberOfRetries": 1},
        ]},
        "maintenanceWindows": [{"startTime": "cron(0 3 ? * SUN *)", "durationInMinutes": 120}],
    }

    inline_id = ctx.unique_name("sim2real-jobtpl-inline-")
    _create_template(iot, role_arn, jobTemplateId=inline_id, document=document, tags=_TAG, **configured)
    ctx.on_cleanup(_teardown(
        lambda t=inline_id: iot.delete_job_template(jobTemplateId=t), "ResourceNotFoundException"
    ))
    inline = iot.describe_job_template(jobTemplateId=inline_id)
    assert inline["jobTemplateId"] == inline_id, f"Describe returned id {inline['jobTemplateId']!r}"
    assert json.loads(inline["document"]) == json.loads(document), (
        f"document read back as {inline['document']!r}"
    )
    for member, given in configured.items():
        assert inline.get(member) == given, (
            f"{member} was set to {given!r} but DescribeJobTemplate returned {inline.get(member)!r}"
        )

    source = f"https://s3.amazonaws.com/{bucket}/{key}"
    sourced_id = ctx.unique_name("sim2real-jobtpl-source-")
    _create_template(
        iot, role_arn, jobTemplateId=sourced_id, documentSource=source, description="document kept in S3", tags=_TAG
    )
    ctx.on_cleanup(_teardown(
        lambda t=sourced_id: iot.delete_job_template(jobTemplateId=t), "ResourceNotFoundException"
    ))
    sourced = iot.describe_job_template(jobTemplateId=sourced_id)
    assert sourced.get("documentSource") == source, (
        f"documentSource read back as {sourced.get('documentSource')!r}, expected {source!r}"
    )
    assert sourced["description"] == "document kept in S3", f"description {sourced['description']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
