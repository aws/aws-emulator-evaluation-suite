"""pii-redaction-job-german-language-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pii-redaction-job-german-language-rejected"
GROUP = "pii-redaction"
SERVICES = ["comprehend", "s3", "iam"]

_SETTLE_BUDGET_S = 600
_INPUT_NAME = "notes.txt"
_INPUT = "Escriba a jane.doe@example.com sobre la reserva.\n"
_ACTIVE = ("SUBMITTED", "IN_PROGRESS")


def _gone_ok(undo, *codes):
    """Run ``undo``; only the listed not-found codes count as already deleted."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _make_bucket(ctx, s3):
    name = ctx.unique_name("sim2real-pii-lang-").lower()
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
    name = ctx.unique_name("sim2real-pii-lang-")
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


def _refusal(call):
    """The (code, message) the call is refused with; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _redaction_request(bucket, role_arn, name, language):
    return {
        "InputDataConfig": {
            "S3Uri": f"s3://{bucket}/in/{_INPUT_NAME}",
            "InputFormat": "ONE_DOC_PER_LINE",
        },
        "OutputDataConfig": {"S3Uri": f"s3://{bucket}/out/"},
        "Mode": "ONLY_REDACTION",
        "RedactionConfig": {
            "PiiEntityTypes": ["EMAIL"],
            "MaskMode": "REPLACE_WITH_PII_ENTITY_TYPE",
        },
        "DataAccessRoleArn": role_arn,
        "JobName": name,
        "LanguageCode": language,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }


def _jobs_named(comprehend, name):
    pages = comprehend.get_paginator("list_pii_entities_detection_jobs").paginate(
        Filter={"JobName": name}
    )
    return [job["JobId"] for page in pages for job in page["PiiEntitiesDetectionJobPropertiesList"]]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """StartPiiEntitiesDetectionJob refuses German, a LanguageCode other analyses accept, with
    ValidationException naming en and es and creates no job, while the same request in es starts one.

    Reference: https://docs.aws.amazon.com/comprehend/latest/dg/redact-api-pii.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    comprehend = ctx.client("comprehend")
    bucket = _make_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key=f"in/{_INPUT_NAME}", Body=_INPUT.encode("utf-8"))
    role_arn = _make_access_role(ctx, iam, bucket)

    refused_name = ctx.unique_name("sim2real-pii-de-")
    got = _refusal(
        lambda: comprehend.start_pii_entities_detection_job(
            **_redaction_request(bucket, role_arn, refused_name, "de")
        )
    )
    expected = (
        "ValidationException",
        "Value 'de' at 'languageCode'failed to satisfy constraint: "
        "Member must satisfy enum value set: [en, es]",
    )
    assert got == expected, f"expected {expected!r}, got {got!r}"

    # fixed-wait: IAM exposes no signal that a new role is assumable; the start retries as well
    time.sleep(10)
    accepted_name = ctx.unique_name("sim2real-pii-es-")
    request = _redaction_request(bucket, role_arn, accepted_name, "es")
    job_id = None
    for attempt in range(7):
        try:
            job_id = comprehend.start_pii_entities_detection_job(**request)["JobId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 6:
                raise
            # IAM exposes no propagation signal: back off and try the start again
            time.sleep(min(2**attempt, 20))
    ctx.on_cleanup(lambda j=job_id: _settle_job(ctx, comprehend, j))
    assert re.fullmatch(r"[0-9a-f]{32}", job_id), (
        f"the Spanish JobId is not 32 lowercase hex characters: {job_id!r}"
    )
    props = _describe(comprehend, job_id)
    assert props["LanguageCode"] == "es" and props["Mode"] == "ONLY_REDACTION", (
        f"the Spanish job reads back as {props['LanguageCode']!r}/{props['Mode']!r}"
    )
    deadline = time.monotonic() + _budget_s(ctx, 60)
    while True:
        listed = _jobs_named(comprehend, accepted_name)
        if listed == [job_id]:
            break
        if time.monotonic() > deadline:
            message = f"listing by name returned {len(listed)} job(s), not the Spanish job"
            if _budget_spent(ctx):
                raise TimeoutError(message)
            raise AssertionError(message)
        # poll-interval: a list can trail the start by a moment
        time.sleep(2)
    assert listed == [job_id], f"listing by name returned {len(listed)} job(s), not the Spanish job"
    # the later job is listed, so a job from the earlier refused start would be listed too
    refused = _jobs_named(comprehend, refused_name)
    assert refused == [], f"the refused request left {len(refused)} job(s) listed under its name"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
