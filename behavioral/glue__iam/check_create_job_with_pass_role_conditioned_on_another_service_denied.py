"""create-job-with-pass-role-conditioned-on-another-service-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-job-with-pass-role-conditioned-on-another-service-denied"
GROUP = "authorization"
SERVICES = ["glue", "iam"]

_TAG = {"sim2real": CHECK}
_SCRIPT_KEY = "scripts/noop.py"


def _teardown(undo, *not_found: str):
    """Cleanup that runs ``undo()``; anything but the resource's not-found codes raises."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _refusal(call) -> tuple[str, str]:
    """The ``(code, message)`` a refused ``call`` raised; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _until_settled(call, settling: tuple[str, ...]):
    """Run ``call``, retrying a code a fresh role or grant answers while it propagates: 10 tries."""
    pause = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in settling or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("retry loop ended without an answer")


def _empty_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _new_role(ctx, iam, prefix: str, principal: dict) -> tuple[str, str]:
    name = ctx.unique_name(prefix)[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        "CreateRole answered an ARN that is not this account's role of the name sent")
    return name, arn


def _grant(ctx, iam, role: str, policy: str, statements: list) -> None:
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity"))


def _session(ctx, sts, role_arn: str, role_name: str):
    """A Glue client signed as a fresh session of ``role_arn``, with that session's ARN."""
    session_name = "sim2real-job-author"
    issued = _until_settled(lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName=session_name), ("AccessDenied",))
    session_arn = issued["AssumedRoleUser"]["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sts::{ctx.account}:assumed-role/"
                        rf"{re.escape(role_name)}/{re.escape(session_name)}", session_arn), (
        "AssumeRole answered a session ARN that is not this account's session of the role assumed")
    creds = issued["Credentials"]
    client = ctx.client("glue", creds={"aws_access_key_id": creds["AccessKeyId"],
                                       "aws_secret_access_key": creds["SecretAccessKey"],
                                       "aws_session_token": creds["SessionToken"]})
    return client, session_arn


def _job_spec(bucket: str, role_arn: str) -> dict:
    return {"Role": role_arn, "MaxCapacity": 0.0625, "Tags": _TAG,
            "Command": {"Name": "pythonshell", "PythonVersion": "3.9",
                        "ScriptLocation": f"s3://{bucket}/{_SCRIPT_KEY}"}}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateJob passes its Role to glue.amazonaws.com: a PassRole grant whose iam:PassedToService
    names another service is denied and no job exists; the same grant naming Glue creates it.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/create-an-iam-role.html
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sts = ctx.client("sts")

    bucket = ctx.unique_name("sim2real-xsvc-cjps-").lower()[:63]
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _empty_bucket(s3, bucket))
    s3.put_object(Bucket=bucket, Key=_SCRIPT_KEY, Body=b"print('noop')\n")

    script_read = [{"Effect": "Allow", "Action": "s3:GetObject",
                    "Resource": f"arn:aws:s3:::{bucket}/{_SCRIPT_KEY}"}]
    job_role, job_role_arn = _new_role(ctx, iam, "sim2real-xsvc-cjps-run-",
                                       {"Service": "glue.amazonaws.com"})
    _grant(ctx, iam, job_role, "read-script", script_read)

    job = ctx.unique_name("sim2real-xsvc-cjps-job-")
    caller_role, caller_arn = _new_role(ctx, iam, "sim2real-xsvc-cjps-caller-",
                                        {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    job_actions = {
        "Effect": "Allow", "Resource": f"arn:aws:glue:{ctx.region}:{ctx.account}:job/{job}",
        "Action": ["glue:CreateJob", "glue:GetJob", "glue:DeleteJob", "glue:TagResource"]}
    # One document holds both statements, so the job grant being visible means the PassRole is too.
    _grant(ctx, iam, caller_role, "jobs", [job_actions, {
        "Effect": "Allow", "Action": "iam:PassRole", "Resource": job_role_arn,
        "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}}])
    author, session_arn = _session(ctx, sts, caller_arn, caller_role)
    # The caller's grant is in effect before any refusal is graded.
    pause = 1.0
    for attempt in range(10):
        unknown = _refusal(lambda: author.get_job(JobName=job))
        if unknown[0] not in ("AccessDeniedException", "UnrecognizedClientException") or attempt == 9:
            break
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    assert unknown == ("EntityNotFoundException", "Job not found."), (
        f"the caller's read of a job not yet created was answered {unknown!r}")

    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))
    denied = _refusal(lambda: author.create_job(Name=job, **_job_spec(bucket, job_role_arn)))
    assert denied == ("AccessDeniedException", (
        f"User: {session_arn} is not authorized to perform: iam:PassRole on resource: "
        f"{job_role_arn} because no identity-based policy allows the iam:PassRole action")), (
        f"CreateJob under a PassRole grant for another service was answered {denied!r}")
    absent = _refusal(lambda: glue.get_job(JobName=job))
    assert absent == ("EntityNotFoundException", "Job not found."), (
        f"after the denied CreateJob a read of the job was answered {absent!r}")

    iam.put_role_policy(RoleName=caller_role, PolicyName="jobs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [job_actions, {
        "Effect": "Allow", "Action": "iam:PassRole", "Resource": job_role_arn,
        "Condition": {"StringEquals": {"iam:PassedToService": "glue.amazonaws.com"}}}]}))
    # A new grant reaches Glue after IAM propagation; each try signs with a fresh session.
    pause = 2.0
    for attempt in range(10):
        author, _ = _session(ctx, sts, caller_arn, caller_role)
        try:
            made = author.create_job(Name=job, **_job_spec(bucket, job_role_arn))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    assert made["Name"] == job, f"CreateJob answered the name {made['Name']!r}, expected {job!r}"
    stored = glue.get_job(JobName=job)["Job"]
    assert (stored["Name"], stored["Role"]) == (job, job_role_arn), (
        f"the created job reads name {stored['Name']!r} with a role equal to the passed one: "
        f"{stored['Role'] == job_role_arn!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
