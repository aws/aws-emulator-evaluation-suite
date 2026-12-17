"""batch-job-describe-reflects-every-member-create-set."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-job-describe-reflects-every-member-create-set"
GROUP = "relation"
SERVICES = ["s3control"]

# A job that stops here is no longer scheduled: it can be left to expire.
_SETTLED = {"Suspended", "Cancelled", "Failed", "Complete"}
_DONE = {"Cancelled", "Failed", "Complete"}


def _guarded(undo, *gone_codes: str):
    """A cleanup that treats only the resource's own not-found codes as already done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _status(s3c, account: str, job_id: str) -> str:
    return s3c.describe_job(AccountId=account, JobId=job_id)["Job"]["Status"]


def _wait_status(ctx, s3c, account: str, job_id: str, wanted: set, budget_s: float) -> str:
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        status = _status(s3c, account, job_id)
        if status in wanted:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"job stayed {status!r}, never reached one of {sorted(wanted)!r}")
        time.sleep(2)


def _stop_job(ctx, s3c, account: str, job_id: str) -> None:
    """Cancel a job that is still waiting or running, then wait until it is done."""
    status = _wait_status(ctx, s3c, account, job_id, _SETTLED | {"Ready", "Active"}, 240.0)
    if status not in _DONE:
        s3c.update_job_status(
            AccountId=account, JobId=job_id, RequestedJobStatus="Cancelled",
            StatusUpdateReason="check finished",
        )
    _wait_status(ctx, s3c, account, job_id, _DONE, 240.0)


def _until_listed_once(read, budget_s: float) -> list:
    """Poll a list read until it holds the row exactly once; listings may trail the create."""
    deadline = time.monotonic() + budget_s
    while True:
        rows = read()
        if len(rows) == 1:
            return rows
        if time.monotonic() > deadline:
            raise AssertionError(f"ListJobs held the job {len(rows)} times, expected once")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeJob returns each member CreateJob set (confirmation, description, manifest,
    operation, priority, report and role) with the value it was given, and ListJobs agrees.
    """
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")
    iam = ctx.client("iam")
    account = ctx.account
    bucket = ctx.unique_name("sim2real-jobrel-").lower()
    role = ctx.unique_name("sim2real-jobrel-")

    create_args = {"Bucket": bucket}
    # us-east-1 is the one Region whose buckets take no LocationConstraint.
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_guarded(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "job-relation"}]}
    )
    for key in ("items/one.txt", "items/two.txt"):
        s3.put_object(Bucket=bucket, Key=key, Body=key.encode())
    manifest_body = f"{bucket},items/one.txt\n{bucket},items/two.txt\n".encode()
    etag = s3.put_object(Bucket=bucket, Key="lists/manifest.csv", Body=manifest_body)["ETag"]
    etag = etag.strip('"')

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "batchoperations.s3.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "job-relation"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: _drop_role(iam, role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    iam.put_role_policy(
        RoleName=role,
        PolicyName="job-bucket",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObjectTagging",
                           "s3:PutObject", "s3:GetBucketLocation"],
                "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"],
            }],
        }),
    )

    description = f"relation {uuid.uuid4().hex[:12]}"
    operation = {"S3PutObjectTagging": {"TagSet": [{"Key": "tier", "Value": "cold"}]}}
    manifest = {
        "Spec": {"Format": "S3BatchOperations_CSV_20180820", "Fields": ["Bucket", "Key"]},
        "Location": {"ObjectArn": f"arn:{partition}:s3:::{bucket}/lists/manifest.csv", "ETag": etag},
    }
    report = {
        "Bucket": f"arn:{partition}:s3:::{bucket}",
        "Format": "Report_CSV_20180820",
        "Enabled": True,
        "Prefix": "job-reports",
        "ReportScope": "FailedTasksOnly",
    }
    priority = 37

    # The new role can be refused until IAM propagates it; bounded retry with backoff.
    job_id = None
    delay = 1.0
    for attempt in range(10):
        try:
            job_id = s3c.create_job(
                AccountId=account,
                ConfirmationRequired=True,
                Operation=operation,
                Report=report,
                ClientRequestToken=str(uuid.uuid4()),
                Manifest=manifest,
                Description=description,
                Priority=priority,
                RoleArn=role_arn,
                Tags=[{"Key": "sim2real", "Value": "job-relation"}],
            )["JobId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    ctx.on_cleanup(lambda jid=job_id: _stop_job(ctx, s3c, account, jid))
    assert isinstance(job_id, str) and 5 <= len(job_id) <= 36 and re.fullmatch(
        r"[a-zA-Z0-9\-_]+", job_id
    ), f"CreateJob returned a JobId outside 5-36 characters of [a-zA-Z0-9-_]: {len(job_id or '')} chars"

    job = s3c.describe_job(AccountId=account, JobId=job_id)["Job"]
    assert job["JobId"] == job_id, "DescribeJob answered for a different job id"
    assert job["JobArn"] == f"arn:{partition}:s3:{ctx.region}:{account}:job/{job_id}", (
        f"JobArn does not name this account, Region and job: shape {job['JobArn'].split(':')[5:]!r}"
    )
    assert job["ConfirmationRequired"] is True, (
        f"ConfirmationRequired read back as {job.get('ConfirmationRequired')!r}"
    )
    assert job["Description"] == description, f"Description read back as {job.get('Description')!r}"
    assert job["Priority"] == priority, f"Priority read back as {job.get('Priority')!r}"
    assert job["RoleArn"] == role_arn, "RoleArn read back as a different role"
    assert job["Operation"] == operation, f"Operation read back as {job.get('Operation')!r}"
    assert job["Manifest"] == manifest, (
        f"Manifest read back as spec {job['Manifest'].get('Spec')!r}, location ETag "
        f"equal {job['Manifest'].get('Location', {}).get('ETag') == etag}"
    )
    assert job["Report"] == report, f"Report read back as {job.get('Report')!r}"
    assert "ManifestGenerator" not in job, "a job created from a manifest reports a generator"

    def _listed():
        rows = []
        token = None
        while True:
            args = {"AccountId": account}
            if token:
                args["NextToken"] = token
            page = s3c.list_jobs(**args)
            rows.extend(page.get("Jobs", []))
            token = page.get("NextToken")
            if not token:
                return [r for r in rows if r["JobId"] == job_id]

    rows = _until_listed_once(_listed, 60.0)
    assert (rows[0]["Description"], rows[0]["Priority"], rows[0]["Operation"]) == (
        description, priority, "S3PutObjectTagging"
    ), f"ListJobs disagrees with DescribeJob: {rows[0]!r}"

    # Stop the job inside the check's own budget, so the role and bucket outlive it.
    _stop_job(ctx, s3c, account, job_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
