"""start-document-classification-job-without-classifier-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-document-classification-job-without-classifier-rejected"
GROUP = "async-jobs"
SERVICES = ["comprehend"]

_NO_MODEL_MESSAGE = "CLASSIFIER_ARN_INVALID_MESSAGE: The provided classifier ARN is invalid."
_UNKNOWN_MODEL_MESSAGE = "RESOURCE_NOT_FOUND: Could not find specified resource."


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was accepted but should have been refused: {answer!r}")


def _guarded(undo, *gone: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            left = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if left:
                raise AssertionError(f"{len(left)} object(s) could not be deleted: {left[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _jobs_named(comprehend, job_name: str) -> list:
    found, token = [], None
    while True:
        kwargs = {"Filter": {"JobName": job_name}}
        if token:
            kwargs["NextToken"] = token
        page = comprehend.list_document_classification_jobs(**kwargs)
        found.extend(page.get("DocumentClassificationJobPropertiesList", []))
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A classification job names the model it runs: with neither a classifier nor a flywheel ARN
    the start is refused as an invalid classifier ARN, a named but unknown classifier is a
    not-found instead, and neither refusal leaves a job behind."""
    comprehend = ctx.client("comprehend")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cdcj-").lower()
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_guarded(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_object(
        Bucket=bucket, Key="docs/input.txt",
        Body=b"The quarterly invoice is attached for your review.\n",
    )

    role = ctx.unique_name("sim2real-cdcj-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "comprehend.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:ListBucket", "s3:PutObject"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="bucket-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_guarded(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="bucket-access"), "NoSuchEntity"
    ))

    job_name = ctx.unique_name("sim2real-cdcj-job-")
    request = {
        "JobName": job_name,
        "InputDataConfig": {"S3Uri": f"s3://{bucket}/docs/", "InputFormat": "ONE_DOC_PER_LINE"},
        "OutputDataConfig": {"S3Uri": f"s3://{bucket}/results/"},
        "DataAccessRoleArn": role_arn,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }

    got = _refusal(lambda: comprehend.start_document_classification_job(**request))
    assert got == ("InvalidRequestException", _NO_MODEL_MESSAGE), (
        f"a job naming no classifier and no flywheel answered {got!r}, expected "
        f"{('InvalidRequestException', _NO_MODEL_MESSAGE)!r}"
    )

    # The legal neighbour names a classifier ARN, well formed, in this account, never created.
    unknown = (
        f"arn:aws:comprehend:{ctx.region}:{ctx.account}:document-classifier/"
        f"{ctx.unique_name('sim2real-cdcj-none-')}"
    )
    got = _refusal(lambda: comprehend.start_document_classification_job(
        DocumentClassifierArn=unknown, **request
    ))
    assert got == ("ResourceNotFoundException", _UNKNOWN_MODEL_MESSAGE), (
        f"a job naming a classifier that does not exist answered {got!r}, expected "
        f"{('ResourceNotFoundException', _UNKNOWN_MODEL_MESSAGE)!r}"
    )

    jobs = _jobs_named(comprehend, job_name)
    assert jobs == [], (
        f"refused starts left {len(jobs)} job(s) named after the request: "
        f"{[j.get('JobStatus') for j in jobs]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
