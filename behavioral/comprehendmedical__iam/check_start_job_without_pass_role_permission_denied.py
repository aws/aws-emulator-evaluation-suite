"""start-job-without-pass-role-permission-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-job-without-pass-role-permission-denied"
GROUP = "auth"
SERVICES = ["comprehendmedical", "iam"]

_UNTRUSTED = (
    "The provided IAM role does not trust Comprehend Medical service principle. "
    "See: https://docs.aws.amazon.com/comprehend-medical/latest/dev/textanalysis-batchapi.html#batch-iam"
)
_TERMINAL = {"COMPLETED", "PARTIAL_SUCCESS", "FAILED", "STOPPED"}
# A job id as the start call returns it: 32 lowercase hexadecimal characters.
_JOB_ID = re.compile(r"[0-9a-f]{32}")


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until_allowed(fn, *propagating: tuple[str, str | None]):
    """Call ``fn`` until it stops answering a ``(code, message)`` pair a fresh grant shows.

    A ``None`` message matches any message carrying that code.
    """
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            seen = {(err["Code"], err["Message"]), (err["Code"], None)}
            if attempt == 9 or not seen & set(propagating):
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _doc(statements: list[dict]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _purge_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _halt_job(ctx, cm, job_id: str) -> None:
    """Stop a running job and wait for a terminal state, so its role and bucket outlive it."""
    status = cm.describe_entities_detection_v2_job(JobId=job_id)[
        "ComprehendMedicalAsyncJobProperties"]["JobStatus"]
    if status not in _TERMINAL and status != "STOP_REQUESTED":
        cm.stop_entities_detection_v2_job(JobId=job_id)
    left = ctx.time_left()
    _budget_s = 240.0 if left is None else max(30.0, min(240.0, left - 20.0))
    deadline = time.monotonic() + _budget_s
    while status not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {status!r} after {_budget_s:.0f}s of waiting to stop")
        time.sleep(2)
        status = cm.describe_entities_detection_v2_job(JobId=job_id)[
            "ComprehendMedicalAsyncJobProperties"]["JobStatus"]


def _listed_names(cm, name: str) -> list[str]:
    names, token = [], None
    while True:
        kwargs = {"Filter": {"JobName": name}, "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = cm.list_entities_detection_v2_jobs(**kwargs)
        names += [p["JobName"] for p in page["ComprehendMedicalAsyncJobPropertiesList"]]
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A caller allowed StartEntitiesDetectionV2Job but not iam:PassRole on the data access role is
    refused with AccessDeniedException naming iam:PassRole; granting PassRole to the service admits it.
    """
    cm = ctx.client("comprehendmedical")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sts = ctx.client("sts")

    bucket = ctx.unique_name("sim2real-xsvc-cmpass-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="intake/chart.txt", Body=b"Started atorvastatin 20 mg nightly.")

    data_role = ctx.unique_name("sim2real-xsvc-cmdata-")
    data_arn = iam.create_role(
        RoleName=data_role,
        AssumeRolePolicyDocument=_doc([{
            "Effect": "Allow", "Principal": {"Service": "comprehendmedical.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }]),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=data_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=data_role, PolicyName="job-data", PolicyDocument=_doc([
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
    ]))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=data_role, PolicyName="job-data"), "NoSuchEntity"))

    caller_role = ctx.unique_name("sim2real-xsvc-cmcall-")
    caller_arn = iam.create_role(
        RoleName=caller_role,
        AssumeRolePolicyDocument=_doc([{
            "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }]),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=caller_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=caller_role, PolicyName="medical-calls", PolicyDocument=_doc([{
        "Effect": "Allow",
        "Action": ["comprehendmedical:StartEntitiesDetectionV2Job", "comprehendmedical:DetectEntitiesV2"],
        "Resource": "*",
    }]))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=caller_role, PolicyName="medical-calls"), "NoSuchEntity"))

    session = "job-submitter"
    partition = caller_arn.split(":")[1]
    principal = f"arn:{partition}:sts::{ctx.account}:assumed-role/{caller_role}/{session}"
    creds = _until_allowed(
        lambda: sts.assume_role(RoleArn=caller_arn, RoleSessionName=session, DurationSeconds=900),
        ("AccessDenied", None),  # the new trust policy takes a moment to reach STS
    )["Credentials"]
    caller = ctx.client("comprehendmedical", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    detect_denied = (
        f"User: {principal} is not authorized to perform: comprehendmedical:DetectEntitiesV2 "
        f"because no identity-based policy allows the comprehendmedical:DetectEntitiesV2 action"
    )
    control = _until_allowed(
        lambda: caller.detect_entities_v2(Text="Started atorvastatin 20 mg nightly."),
        ("AccessDeniedException", detect_denied),
    )
    drugs = {e["Text"] for e in control["Entities"] if e["Category"] == "MEDICATION"}
    assert "atorvastatin" in drugs, f"the caller's own DetectEntitiesV2 found medications {drugs!r}"

    job_name = ctx.unique_name("sim2real-xsvc-cmjob-")

    def start():
        return caller.start_entities_detection_v2_job(
            InputDataConfig={"S3Bucket": bucket, "S3Key": "intake/"},
            OutputDataConfig={"S3Bucket": bucket, "S3Key": "entities/"},
            DataAccessRoleArn=data_arn, LanguageCode="en", JobName=job_name,
        )

    pass_denied = (
        f"User: {principal} is not authorized to perform: iam:PassRole on resource: {data_arn} "
        f"because no identity-based policy allows the iam:PassRole action"
    )
    code, message = _refusal(start)
    assert code == "AccessDeniedException", f"a start without iam:PassRole gave {code!r}"
    assert message == pass_denied, f"the PassRole refusal read {message!r}"
    listed = _listed_names(cm, job_name)
    assert listed == [], f"the refused start still listed jobs named after it: {listed!r}"

    iam.put_role_policy(RoleName=caller_role, PolicyName="pass-data-role", PolicyDocument=_doc([{
        "Effect": "Allow",
        "Action": "iam:PassRole",
        "Resource": data_arn,
        "Condition": {"StringEquals": {"iam:PassedToService": "comprehendmedical.amazonaws.com"}},
    }]))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=caller_role, PolicyName="pass-data-role"), "NoSuchEntity"))

    job_id = _until_allowed(
        start, ("AccessDeniedException", pass_denied), ("InvalidRequestException", _UNTRUSTED),
    )["JobId"]
    ctx.on_cleanup(lambda: _halt_job(ctx, cm, job_id))
    assert isinstance(job_id, str) and _JOB_ID.fullmatch(job_id), (
        f"the admitted start returned JobId {job_id!r}, not 32 hexadecimal characters"
    )
    # The same name filter that read empty after the refusal finds the admitted job once it lists.
    listed, deadline = _listed_names(cm, job_name), time.monotonic() + 60.0
    while not listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _listed_names(cm, job_name)
    assert listed == [job_name], f"the admitted job's name filter listed {listed!r}"
    props = cm.describe_entities_detection_v2_job(JobId=job_id)["ComprehendMedicalAsyncJobProperties"]
    assert props["JobName"] == job_name, f"the admitted job is named {props['JobName']!r}"
    assert props["DataAccessRoleArn"] == data_arn, (
        f"the admitted job carries role {props['DataAccessRoleArn']!r}, not the role it was passed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
