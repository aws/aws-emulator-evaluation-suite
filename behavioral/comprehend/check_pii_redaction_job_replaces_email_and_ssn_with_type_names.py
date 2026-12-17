"""pii-redaction-job-replaces-email-and-ssn-with-type-names."""

from __future__ import annotations

import json
import re
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pii-redaction-job-replaces-email-and-ssn-with-type-names"
GROUP = "pii-redaction"
SERVICES = ["comprehend", "s3", "iam"]

_JOB_BUDGET_S = 1500
_SETTLE_BUDGET_S = 600
_INPUT_NAME = "records.txt"
_INPUT = (
    "Mary Major asked us to write to mary.major@example.com about her claim.\n"
    "Her SSN on file is 123-45-6789 and the claim stays open until Friday.\n"
    "The meeting moved to the third floor conference room.\n"
)
_REDACTED = (
    "Mary Major asked us to write to [EMAIL] about her claim.\n"
    "Her SSN on file is [SSN] and the claim stays open until Friday.\n"
    "The meeting moved to the third floor conference room.\n"
)
_ACTIVE = ("SUBMITTED", "IN_PROGRESS")


def _gone_ok(undo, *codes):
    """Run ``undo``; only the listed not-found codes count as already deleted."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _make_bucket(ctx, s3):
    name = ctx.unique_name("sim2real-pii-redact-").lower()
    request = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint
    if ctx.region != "us-east-1":
        request["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**request)
    ctx.on_cleanup(lambda b=name: _empty_then_delete(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_then_delete(s3, bucket):
    def undo():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)

    _gone_ok(undo, "NoSuchBucket")


def _make_access_role(ctx, iam, bucket):
    """A role Comprehend assumes to read the input and write the output in the check's bucket."""
    name = ctx.unique_name("sim2real-pii-redact-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "comprehend.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _delete_role(iam, n))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bucket-io", PolicyDocument=json.dumps(access))
    return arn


def _delete_role(iam, name):
    _gone_ok(lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-io"), "NoSuchEntity")
    _gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")


def _describe(comprehend, job_id):
    return comprehend.describe_pii_entities_detection_job(JobId=job_id)[
        "PiiEntitiesDetectionJobProperties"
    ]


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _wait_terminal(ctx, comprehend, job_id, budget_s):
    """Poll the job until it leaves SUBMITTED and IN_PROGRESS, within the time the runner allows."""
    deadline = time.monotonic() + _budget_s(ctx, budget_s)
    delay = 2.0
    while True:
        props = _describe(comprehend, job_id)
        if props["JobStatus"] not in _ACTIVE + ("STOP_REQUESTED",):
            return props
        if time.monotonic() > deadline:
            message = f"job still {props['JobStatus']} when its wait ran out"
            if _budget_spent(ctx):
                raise TimeoutError(message)
            raise AssertionError(message)
        # poll-interval: an analysis job runs for minutes; back off from 2 s to 20 s
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _settle_job(ctx, comprehend, job_id):
    """Stop the job if it is still running and wait until it is terminal, so its role outlives it."""
    if _describe(comprehend, job_id)["JobStatus"] in _ACTIVE:
        _gone_ok(
            lambda: comprehend.stop_pii_entities_detection_job(JobId=job_id), "JobNotFoundException"
        )
    _wait_terminal(ctx, comprehend, job_id, _SETTLE_BUDGET_S)


def _start_redaction(ctx, comprehend, bucket, role_arn):
    """Start the job, retrying only while the new role is not yet assumable."""
    request = {
        "InputDataConfig": {
            "S3Uri": f"s3://{bucket}/in/{_INPUT_NAME}",
            "InputFormat": "ONE_DOC_PER_LINE",
        },
        "OutputDataConfig": {"S3Uri": f"s3://{bucket}/out/"},
        "Mode": "ONLY_REDACTION",
        "RedactionConfig": {
            "PiiEntityTypes": ["EMAIL", "SSN"],
            "MaskMode": "REPLACE_WITH_PII_ENTITY_TYPE",
        },
        "DataAccessRoleArn": role_arn,
        "JobName": ctx.unique_name("sim2real-pii-redact-"),
        "LanguageCode": "en",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    for attempt in range(7):
        try:
            return comprehend.start_pii_entities_detection_job(**request)["JobId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise
            # IAM exposes no propagation signal: back off and try the start again
            time.sleep(min(2**attempt, 20))
    return comprehend.start_pii_entities_detection_job(**request)["JobId"]


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PII job in ONLY_REDACTION mode with REPLACE_WITH_PII_ENTITY_TYPE writes a copy of the input
    in which the email reads [EMAIL] and the SSN reads [SSN], every other byte unchanged.

    Reference: https://docs.aws.amazon.com/comprehend/latest/dg/redact-api-pii.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    comprehend = ctx.client("comprehend")
    bucket = _make_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key=f"in/{_INPUT_NAME}", Body=_INPUT.encode("utf-8"))
    role_arn = _make_access_role(ctx, iam, bucket)
    # fixed-wait: IAM exposes no signal that a new role is assumable; the start retries as well
    time.sleep(10)

    job_id = _start_redaction(ctx, comprehend, bucket, role_arn)
    ctx.on_cleanup(lambda j=job_id: _settle_job(ctx, comprehend, j))
    assert re.fullmatch(r"[0-9a-f]{32}", job_id), (
        f"the JobId is not 32 lowercase hex characters: {job_id!r}"
    )

    final = _wait_terminal(ctx, comprehend, job_id, _JOB_BUDGET_S)
    assert final["JobStatus"] == "COMPLETED", (
        f"redaction job ended {final['JobStatus']!r}: {final.get('Message')!r}"
    )
    assert final["Mode"] == "ONLY_REDACTION", f"job reports Mode {final['Mode']!r}"

    out = urlparse(final["OutputDataConfig"]["S3Uri"])
    assert out.scheme == "s3" and out.netloc == bucket, f"output went to {out.geturl()!r}"
    prefix = out.path.lstrip("/")
    assert prefix.startswith("out/"), f"output prefix {prefix!r} is outside the requested out/"
    keys = [
        item["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
        for item in page.get("Contents", [])
    ]
    redacted_keys = [k for k in keys if k.endswith(f"/{_INPUT_NAME}.out")]
    assert len(redacted_keys) == 1, (
        f"expected one {_INPUT_NAME}.out under {prefix!r}, found {keys!r}"
    )

    body = s3.get_object(Bucket=bucket, Key=redacted_keys[0])["Body"].read()
    assert body == _REDACTED.encode("utf-8"), (
        f"redacted copy differs from the expected bytes: {body!r}"
    )
    original = s3.get_object(Bucket=bucket, Key=f"in/{_INPUT_NAME}")["Body"].read()
    assert original == _INPUT.encode("utf-8"), f"the input object changed: {original!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
