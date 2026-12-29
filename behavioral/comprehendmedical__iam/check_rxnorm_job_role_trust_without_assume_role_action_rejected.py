"""rxnorm-job-role-trust-without-assume-role-action-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rxnorm-job-role-trust-without-assume-role-action-rejected"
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


def _role_trust(actions: list[str]) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "comprehendmedical.amazonaws.com"},
            "Action": actions,
        }],
    })


def _bucket_access(bucket: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    })


def _purge_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _make_role(ctx, iam, name: str, actions: list[str], bucket: str) -> str:
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_role_trust(actions),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="job-data", PolicyDocument=_bucket_access(bucket))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="job-data"), "NoSuchEntity"))
    return arn


def _halt_job(ctx, cm, job_id: str) -> None:
    """Stop a running job and wait for a terminal state, so its role and bucket outlive it."""
    status = cm.describe_rx_norm_inference_job(JobId=job_id)[
        "ComprehendMedicalAsyncJobProperties"]["JobStatus"]
    if status not in _TERMINAL and status != "STOP_REQUESTED":
        cm.stop_rx_norm_inference_job(JobId=job_id)
    left = ctx.time_left()
    _budget_s = 240.0 if left is None else max(30.0, min(240.0, left - 20.0))
    deadline = time.monotonic() + _budget_s
    while status not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {status!r} after {_budget_s:.0f}s of waiting to stop")
        time.sleep(2)
        status = cm.describe_rx_norm_inference_job(JobId=job_id)[
            "ComprehendMedicalAsyncJobProperties"]["JobStatus"]


def _job_names(cm, name: str) -> list[str]:
    ids, token = [], None
    while True:
        kwargs = {"Filter": {"JobName": name}, "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = cm.list_rx_norm_inference_jobs(**kwargs)
        ids += [p["JobName"] for p in page["ComprehendMedicalAsyncJobPropertiesList"]]
        token = page.get("NextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartRxNormInferenceJob refuses a role whose trust names comprehendmedical.amazonaws.com but grants
    only sts:TagSession (InvalidRequestException); a twin also granting sts:AssumeRole starts a job.
    """
    cm = ctx.client("comprehendmedical")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-cmrx-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="orders/rx.txt", Body=b"Take lisinopril 10 mg by mouth once daily.")

    wrong_name = ctx.unique_name("sim2real-xsvc-cmtag-")
    wrong_arn = _make_role(ctx, iam, wrong_name, ["sts:TagSession"], bucket)
    twin_name = ctx.unique_name("sim2real-xsvc-cmok-")
    twin_arn = _make_role(ctx, iam, twin_name, ["sts:AssumeRole", "sts:TagSession"], bucket)

    def start(role_arn: str, job_name: str):
        return cm.start_rx_norm_inference_job(
            InputDataConfig={"S3Bucket": bucket, "S3Key": "orders/"},
            OutputDataConfig={"S3Bucket": bucket, "S3Key": "linked/"},
            DataAccessRoleArn=role_arn, LanguageCode="en", JobName=job_name,
        )

    # A new role is refused with the untrusted message until it reaches the service.
    job_id, delay = None, 2.0
    for attempt in range(10):
        try:
            job_id = start(twin_arn, twin_name)["JobId"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "InvalidRequestException" or err["Message"] != _UNTRUSTED:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    ctx.on_cleanup(lambda: _halt_job(ctx, cm, job_id))
    assert isinstance(job_id, str) and _JOB_ID.fullmatch(job_id), (
        f"the trusted twin role returned JobId {job_id!r}, not 32 hexadecimal characters"
    )

    code, message = _refusal(lambda: start(wrong_arn, wrong_name))
    assert code == "InvalidRequestException", f"a role trusted only for sts:TagSession gave {code!r}"
    assert message == _UNTRUSTED, f"the untrusted-role refusal read {message!r}"

    # The same name filter finds the twin's job once it is listed, so an empty read means absence.
    listed, deadline = _job_names(cm, twin_name), time.monotonic() + 60.0
    while not listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _job_names(cm, twin_name)
    assert listed == [twin_name], f"the twin's job name filter listed {listed!r}"
    refused = _job_names(cm, wrong_name)
    assert refused == [], f"the refused start still listed jobs named after it: {refused!r}"
    accepted = cm.describe_rx_norm_inference_job(JobId=job_id)["ComprehendMedicalAsyncJobProperties"]
    assert accepted["JobName"] == twin_name, f"the twin's job is named {accepted['JobName']!r}"
    assert accepted["DataAccessRoleArn"] == twin_arn, (
        f"the twin's job carries role {accepted['DataAccessRoleArn']!r}, not the role it was started with"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
