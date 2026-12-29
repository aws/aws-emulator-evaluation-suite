"""pii-job-caller-without-pass-role-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pii-job-caller-without-pass-role-rejected"
GROUP = "access-role"
SERVICES = ["comprehend", "iam"]

_STOP_WAIT_S = 600.0
_DATA_POLICY = "job-bucket-io"
_CALLER_POLICY = "start-pii-jobs"


def _skip_if_absent(undo, *absent_codes):
    """Run a delete; only the resource's own not-found codes mean it is already gone."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in absent_codes:
            raise


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check, naming it."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the start was expected to be refused but returned {answer!r}")


def _job_status(comprehend, job_id):
    return comprehend.describe_pii_entities_detection_job(JobId=job_id)[
        "PiiEntitiesDetectionJobProperties"
    ]["JobStatus"]


def _halt(ctx, comprehend, job_id):
    """Stop the job if it still runs and wait for a terminal status, so its role outlives it."""
    if _job_status(comprehend, job_id) in ("SUBMITTED", "IN_PROGRESS"):
        _skip_if_absent(
            lambda: comprehend.stop_pii_entities_detection_job(JobId=job_id),
            "JobNotFoundException",
        )
    left = ctx.time_left()
    end = time.monotonic() + (_STOP_WAIT_S if left is None else max(5.0, min(_STOP_WAIT_S, left - 10.0)))
    nap = 2.0
    while True:
        status = _job_status(comprehend, job_id)
        if status in ("COMPLETED", "FAILED", "STOPPED"):
            return status
        if time.monotonic() >= end:
            raise AssertionError(f"job still {status!r} when the stop wait ended")
        # poll-interval: a stop lands within minutes; back off from 2 s to 20 s
        time.sleep(min(nap, max(0.0, end - time.monotonic())))
        nap = min(nap * 2, 20.0)


def _drop_role(iam, name, policy):
    _skip_if_absent(lambda: iam.delete_role_policy(RoleName=name, PolicyName=policy), "NoSuchEntity")
    _skip_if_absent(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")


def _names_by_job(ctx, comprehend, job_name):
    """Ids of every PII job carrying exactly this name, paged to the end of the listing."""
    ids, token = [], None
    while (ctx.time_left() or 900.0) > 30:
        kwargs = {"Filter": {"JobName": job_name}}
        if token:
            kwargs["NextToken"] = token
        page = comprehend.list_pii_entities_detection_jobs(**kwargs)
        ids += [j["JobId"] for j in page["PiiEntitiesDetectionJobPropertiesList"]]
        token = page.get("NextToken")
        if not token:
            return ids
    raise AssertionError(f"listing jobs named {job_name!r} did not finish in the run's time")


def _assume(sts, role_arn, session):
    """Credentials of the caller role, retrying while its new trust policy is still propagating."""
    for attempt in range(8):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=session, DurationSeconds=900)
            return got["Credentials"], got["AssumedRoleUser"]["Arn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
            # a new role cannot be assumed until IAM propagates it; back off between attempts
            time.sleep(min(2 ** (attempt + 1), 30))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A caller allowed comprehend:StartPiiEntitiesDetectionJob but not iam:PassRole on the data
    access role is refused with AccessDeniedException and no job is made; once its policy allows
    passing that role to Comprehend, the identical request starts the job.

    Reference: https://docs.aws.amazon.com/comprehend/latest/dg/security_iam_id-based-policy-examples.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    comprehend = ctx.client("comprehend")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-xsvc-pass-").lower()
    bucket_arn = f"arn:{partition}:s3:::{bucket}"

    data_role = ctx.unique_name("sim2real-xsvc-pass-data-")
    data_trust = {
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
    data_arn = iam.create_role(
        RoleName=data_role,
        AssumeRolePolicyDocument=json.dumps(data_trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=data_role: _drop_role(iam, n, _DATA_POLICY))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(data_role)}", data_arn), (
        f"CreateRole answered an ARN that does not name the data access role: {data_arn!r}"
    )
    iam.put_role_policy(
        RoleName=data_role,
        PolicyName=_DATA_POLICY,
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": bucket_arn},
                    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"{bucket_arn}/in/*"},
                    {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"{bucket_arn}/out/*"},
                ],
            }
        ),
    )

    caller_role = ctx.unique_name("sim2real-xsvc-pass-caller-")
    caller_trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    caller_arn = iam.create_role(
        RoleName=caller_role,
        AssumeRolePolicyDocument=json.dumps(caller_trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=caller_role: _drop_role(iam, n, _CALLER_POLICY))
    start_only = {
        "Effect": "Allow",
        "Action": ["comprehend:StartPiiEntitiesDetectionJob", "comprehend:TagResource"],
        "Resource": "*",
    }
    iam.put_role_policy(
        RoleName=caller_role,
        PolicyName=_CALLER_POLICY,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [start_only]}),
    )

    create = {"Bucket": bucket}
    # S3 takes no LocationConstraint in us-east-1 and needs one in every other Region
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)

    def _drop_bucket():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(lambda: _skip_if_absent(_drop_bucket, "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_object(
        Bucket=bucket, Key="in/letter.txt", Body=b"Reply to paulo.santos@example.com by Friday.\n"
    )

    # fixed-wait: IAM reports no moment new role policies take effect, and a job started before
    # its data access policy does fails in the background; each first use below also retries
    time.sleep(15)

    creds, session_arn = _assume(sts, caller_arn, "start-pii-job")
    assert re.fullmatch(
        rf"arn:{partition}:sts::{ctx.account}:assumed-role/{re.escape(caller_role)}/start-pii-job",
        session_arn,
    ), f"AssumeRole answered a session ARN of unexpected form: {session_arn!r}"
    as_caller = ctx.client(
        "comprehend",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )
    job_name = ctx.unique_name("sim2real-pass-")
    request = {
        "InputDataConfig": {"S3Uri": f"s3://{bucket}/in/", "InputFormat": "ONE_DOC_PER_LINE"},
        "OutputDataConfig": {"S3Uri": f"s3://{bucket}/out/"},
        "Mode": "ONLY_OFFSETS",
        "DataAccessRoleArn": data_arn,
        "JobName": job_name,
        "LanguageCode": "en",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    # Stop any job carrying this name, should a start be wrongly accepted, before trying one.
    ctx.on_cleanup(
        lambda: [_halt(ctx, comprehend, j) for j in _names_by_job(ctx, comprehend, job_name)]
    )

    pass_denied = (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: iam:PassRole on resource: {data_arn} "
        "because no identity-based policy allows the iam:PassRole action",
    )
    got = None
    for attempt in range(8):
        got = _refused(lambda: as_caller.start_pii_entities_detection_job(**request))
        # until the caller's own comprehend grant propagates, the refusal names that action instead
        if got[0] != "AccessDeniedException" or "iam:PassRole" in got[1] or attempt == 7:
            break
        time.sleep(min(2 ** (attempt + 1), 30))
    assert got == pass_denied, f"a caller without iam:PassRole drew {got!r}"
    assert _names_by_job(ctx, comprehend, job_name) == [], "the refused start still made a job"

    pass_role = {
        "Effect": "Allow",
        "Action": "iam:PassRole",
        "Resource": data_arn,
        "Condition": {"StringEquals": {"iam:PassedToService": "comprehend.amazonaws.com"}},
    }
    iam.put_role_policy(
        RoleName=caller_role,
        PolicyName=_CALLER_POLICY,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [start_only, pass_role]}),
    )
    job_id = None
    for attempt in range(8):
        try:
            job_id = as_caller.start_pii_entities_detection_job(**request)["JobId"]
            break
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if seen != pass_denied or attempt == 7:
                raise
            # the widened caller policy is not yet in effect; back off before the identical start
            time.sleep(min(2 ** (attempt + 1), 30))
    assert re.fullmatch(r"[0-9a-f]{32}", str(job_id)), f"restored start JobId: {job_id!r}"

    end = time.monotonic() + 120.0
    listed = _names_by_job(ctx, comprehend, job_name)
    while job_id not in listed:
        if time.monotonic() >= end:
            raise AssertionError(f"the started job never listed under its name: {listed!r}")
        time.sleep(2.0)
        listed = _names_by_job(ctx, comprehend, job_name)
    assert listed == [job_id], f"jobs named {job_name!r}: {listed!r}, expected only the restored one"
    final = _halt(ctx, comprehend, job_id)
    assert final in ("COMPLETED", "STOPPED"), f"the restored job ended {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
