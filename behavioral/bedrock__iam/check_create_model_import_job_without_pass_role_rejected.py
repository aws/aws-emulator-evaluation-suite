"""create-model-import-job-without-pass-role-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-model-import-job-without-pass-role-rejected"
GROUP = "overly-permissive"
SERVICES = ["bedrock", "iam"]

_CALLER_POLICY = "import-submit"
_SESSION = "import-submitter"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _role(ctx, iam, prefix: str, trust_statement: dict, policy_name: str, policy: dict) -> tuple:
    """A tagged role with one inline policy, both torn down at the end; returns (name, arn)."""
    name = ctx.unique_name(prefix)
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [trust_statement]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=policy_name, PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(
            lambda n=name, p=policy_name: iam.delete_role_policy(RoleName=n, PolicyName=p),
            "NoSuchEntity",
        )
    )
    return name, arn


def _caller_session(ctx, role_arn: str):
    sts = ctx.client("sts")
    pause = 1.0
    for attempt in range(10):
        try:
            out = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    creds = out["Credentials"]
    client = ctx.client(
        "bedrock",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )
    return client, out["AssumedRoleUser"]["Arn"]


def _listed_jobs_once_allowed(client, job_name: str) -> list:
    """ListModelImportJobs for ``job_name``, retried while the caller's new policy propagates."""
    pause = 1.0
    for attempt in range(10):
        try:
            return client.list_model_import_jobs(nameContains=job_name)["modelImportJobSummaries"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _import_refusal(submit) -> tuple:
    """(code, message) of the refused submit; an unexpected success raises naming the job."""
    pause = 2.0
    for attempt in range(10):
        try:
            accepted = submit()
        except ClientError as exc:
            err = exc.response["Error"]
            msg = err.get("Message", "")
            # A just-created service role can read as not yet assumable by Bedrock, and the
            # caller's new allow on the create action can still be propagating.
            role_pending = err["Code"] == "ValidationException" and "role" in msg.lower()
            allow_pending = err["Code"] == "AccessDeniedException" and "bedrock:CreateModelImportJob" in msg
            if (role_pending or allow_pending) and attempt < 9:
                time.sleep(pause)
                pause = min(pause * 2, 16.0)
                continue
            return err["Code"], msg
        raise AssertionError(f"CreateModelImportJob was accepted without iam:PassRole: {accepted!r}")
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A caller allowed bedrock:CreateModelImportJob but not iam:PassRole on the job's service
    role is refused with AccessDeniedException naming iam:PassRole and that role, and no import
    job or imported model appears, while the same caller can still list import jobs.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/model-customization-import-model-job.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bedrock = ctx.client("bedrock")

    bucket = ctx.unique_name("sim2real-xsvc-cmi-").lower()
    if ctx.region == "us-east-1":  # CreateBucket refuses a us-east-1 LocationConstraint
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _empty_and_drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    _, service_arn = _role(
        ctx,
        iam,
        "sim2real-xsvc-cmisvc-",
        {
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        },
        "weights-read",
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:ListBucket"],
                    "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                }
            ],
        },
    )
    caller_name, caller_arn = _role(
        ctx,
        iam,
        "sim2real-xsvc-cmicall-",
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        },
        _CALLER_POLICY,
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["bedrock:CreateModelImportJob", "bedrock:ListModelImportJobs"],
                    "Resource": "*",
                }
            ],
        },
    )
    caller, session_arn = _caller_session(ctx, caller_arn)
    assert session_arn == f"arn:aws:sts::{ctx.account}:assumed-role/{caller_name}/{_SESSION}", (
        "the assumed session ARN does not name the caller role and session"
    )

    job_name = ctx.unique_name("sim2real-xsvc-cmijob-")
    model_name = ctx.unique_name("sim2real-xsvc-cmimodel-")
    assert _listed_jobs_once_allowed(caller, job_name) == [], (
        "the caller's ListModelImportJobs already listed a job under the check's fresh name"
    )

    code, message = _import_refusal(
        lambda: caller.create_model_import_job(
            jobName=job_name,
            importedModelName=model_name,
            roleArn=service_arn,
            modelDataSource={"s3DataSource": {"s3Uri": f"s3://{bucket}/weights/"}},
        )
    )
    assert (code, message) == (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: iam:PassRole on resource: "
        f"{service_arn} because no identity-based policy allows the iam:PassRole action",
    ), f"the submit without iam:PassRole got {code!r}: {message!r}"

    jobs = bedrock.list_model_import_jobs(nameContains=job_name)["modelImportJobSummaries"]
    assert jobs == [], f"the refused submit left {len(jobs)} import job(s) under its name"
    models = bedrock.list_imported_models(nameContains=model_name)["modelSummaries"]
    assert models == [], f"the refused submit left {len(models)} imported model(s) under its name"
    assert _listed_jobs_once_allowed(caller, job_name) == [], (
        "the caller's own ListModelImportJobs listed a job after the refused submit"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
