"""start-policy-generation-access-role-without-get-trail-rejected."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-policy-generation-access-role-without-get-trail-rejected"
GROUP = "policy-generation"
SERVICES = ["accessanalyzer", "cloudtrail"]

_TAG = {"Key": "sim2real", "Value": CHECK}
# What the service answers while a role created moments ago is not usable yet.
_NOT_YET_USABLE = (
    "Invalid accessRole: Unauthorized to perform sts:AssumeRole",
    "Validation error occurred while calling cloudtrail:GetTrail: "
    "The security token included in the request is invalid.",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _trail_bucket_policy(bucket: str, account: str, trail_arn: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": f"arn:aws:s3:::{bucket}",
                "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}},
            },
            {
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{account}/*",
                "Condition": {"StringEquals": {"aws:SourceArn": trail_arn,
                                               "s3:x-amz-acl": "bucket-owner-full-control"}},
            },
        ],
    })


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, name: str) -> None:
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _reader_policy(bucket: str, with_get_trail: bool) -> str:
    stmts = [
        {"Effect": "Allow",
         "Action": ["iam:GetServiceLastAccessedDetails", "iam:GenerateServiceLastAccessedDetails"],
         "Resource": "*"},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
    ]
    if with_get_trail:
        stmts.append({"Effect": "Allow", "Action": "cloudtrail:GetTrail", "Resource": "*"})
    return json.dumps({"Version": "2012-10-17", "Statement": stmts})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartPolicyGeneration refuses an access role that may not read the named trail, mints no
    job for it, and accepts the identical request once the role is granted cloudtrail:GetTrail.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-generation.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    ct = ctx.client("cloudtrail")
    aa = ctx.client("accessanalyzer")
    account, region = ctx.account, ctx.region

    bucket = ctx.unique_name("sim2real-xsvc-pgdeny-").lower()
    trail = ctx.unique_name("sim2real-xsvc-pgdeny-trail-")
    trail_arn = f"arn:aws:cloudtrail:{region}:{account}:trail/{trail}"
    create = {"Bucket": bucket}
    if region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    s3.put_bucket_policy(Bucket=bucket, Policy=_trail_bucket_policy(bucket, account, trail_arn))
    ct.create_trail(Name=trail, S3BucketName=bucket, TagsList=[_TAG])
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))
    assert ct.get_trail(Name=trail)["Trail"]["TrailARN"] == trail_arn, "trail reads back another ARN"

    reader = ctx.unique_name("sim2real-xsvc-pgdeny-reader-")
    reader_arn = iam.create_role(
        RoleName=reader,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "access-analyzer.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[_TAG],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, reader), "NoSuchEntity"))
    iam.put_role_policy(RoleName=reader, PolicyName="read",
                        PolicyDocument=_reader_policy(bucket, with_get_trail=False))

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    request = {
        "policyGenerationDetails": {"principalArn": reader_arn},
        "cloudTrailDetails": {
            "accessRole": reader_arn,
            "startTime": now - datetime.timedelta(hours=1),
            "endTime": now,
            "trails": [{"cloudTrailArn": trail_arn, "regions": [region]}],
        },
    }

    # A role created moments ago is not yet assumable by the service; wait that out first.
    for attempt in range(10):
        got = _refusal(lambda: aa.start_policy_generation(**request))
        if got[1] not in _NOT_YET_USABLE or attempt == 9:
            break
        time.sleep(min(2 ** attempt, 15))
    # The service names its own session of the role; only its shape is known in advance.
    head = f"Validation error occurred while calling cloudtrail:GetTrail: User: arn:aws:sts::{account}:assumed-role/{reader}/"
    session = got[1][len(head):].split(" ", 1)[0] if got[1].startswith(head) else ""
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", session), (
        f"the refusal does not name a session of the access role: {got!r}"
    )
    expected = (
        "ValidationException",
        f"{head}{session} is not authorized to perform: cloudtrail:GetTrail on resource: "
        f"{trail_arn} because no identity-based policy allows the cloudtrail:GetTrail action",
    )
    assert got == expected, f"a role without cloudtrail:GetTrail was refused with {got!r}"

    jobs = aa.list_policy_generations(principalArn=reader_arn)["policyGenerations"]
    assert jobs == [], f"the refused request left {len(jobs)} policy generation(s)"

    iam.put_role_policy(RoleName=reader, PolicyName="read",
                        PolicyDocument=_reader_policy(bucket, with_get_trail=True))
    job_id = None
    for attempt in range(10):
        try:
            job_id = aa.start_policy_generation(**request)["jobId"]
            break
        except ClientError as exc:
            # The added permission takes effect after IAM propagates it.
            msg = exc.response["Error"].get("Message", "")
            if not msg.startswith(head) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))

    def _stop(jid=job_id) -> None:
        if aa.get_generated_policy(jobId=jid)["jobDetails"]["status"] == "IN_PROGRESS":
            aa.cancel_policy_generation(jobId=jid)

    ctx.on_cleanup(_stop)

    listed = aa.list_policy_generations(principalArn=reader_arn)["policyGenerations"]
    assert [j["jobId"] for j in listed] == [job_id], (
        f"after the grant, {len(listed)} generation(s) listed for the role, expected the one started"
    )
    assert listed[0]["principalArn"] == reader_arn, "the listed generation names another principal"

    status = aa.get_generated_policy(jobId=job_id)["jobDetails"]["status"]
    if status == "IN_PROGRESS":
        aa.cancel_policy_generation(jobId=job_id)
    deadline = time.monotonic() + 60
    while status == "IN_PROGRESS":
        if time.monotonic() > deadline:
            raise AssertionError("the accepted generation stayed IN_PROGRESS after it was cancelled")
        time.sleep(2)
        status = aa.get_generated_policy(jobId=job_id)["jobDetails"]["status"]
    assert status in ("CANCELED", "SUCCEEDED"), f"the accepted generation ended {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
