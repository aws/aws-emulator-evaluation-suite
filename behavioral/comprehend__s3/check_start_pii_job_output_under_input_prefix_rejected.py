"""start-pii-job-output-under-input-prefix-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-pii-job-output-under-input-prefix-rejected"
GROUP = "async-pii"
SERVICES = ["comprehend", "s3"]

_INPUT_KEY = "intake/claims.txt"
_INPUT = "File the refund for jo.lindqvist@example.com today.\n"
_RUNNING = ("SUBMITTED", "IN_PROGRESS", "STOP_REQUESTED")
_SETTLE_BUDGET_S = 900.0


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the start to be refused, but it returned {result!r}")


def _wipe_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role):
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="intake-io"),
              "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _job_role(ctx, iam, bucket):
    role = ctx.unique_name("sim2real-xsvc-piinest-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "comprehend.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="intake-io", PolicyDocument=json.dumps(grant))
    return arn


def _cap(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _props(comprehend, job_id):
    return comprehend.describe_pii_entities_detection_job(JobId=job_id)[
        "PiiEntitiesDetectionJobProperties"
    ]


def _await_end(ctx, comprehend, job_id, cap_s):
    """Poll the job until it leaves its running states; raise when the wait runs out."""
    deadline = time.monotonic() + _cap(ctx, cap_s)
    pause = 2.0
    while True:
        props = _props(comprehend, job_id)
        if props["JobStatus"] not in _RUNNING:
            return props
        if time.monotonic() > deadline:
            raise AssertionError(f"PII job still {props['JobStatus']!r} when the wait ran out")
        # poll-interval: an analysis job runs for minutes; back off from 2 s to 15 s
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _wind_down(ctx, comprehend, job_id):
    """Stop the job if it still runs and wait for a terminal state, so its role outlives it."""
    if _props(comprehend, job_id)["JobStatus"] in ("SUBMITTED", "IN_PROGRESS"):
        _teardown(lambda: comprehend.stop_pii_entities_detection_job(JobId=job_id),
                  "JobNotFoundException")()
    _await_end(ctx, comprehend, job_id, _SETTLE_BUDGET_S)


def _named_jobs(comprehend, job_name):
    """Ids of every PII job carrying ``job_name``, across all pages."""
    ids, token = [], None
    while True:
        kwargs = {"Filter": {"JobName": job_name}}
        if token:
            kwargs["NextToken"] = token
        page = comprehend.list_pii_entities_detection_jobs(**kwargs)
        ids += [p["JobId"] for p in page.get("PiiEntitiesDetectionJobPropertiesList", [])]
        token = page.get("NextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PII job whose output S3Uri sits under its input S3Uri prefix is refused and creates no job,
    while the same request with a disjoint output location in the same bucket starts one.

    Reference: https://docs.aws.amazon.com/comprehend/latest/APIReference/API_StartPiiEntitiesDetectionJob.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    comprehend = ctx.client("comprehend")

    bucket = ctx.unique_name("sim2real-xsvc-piinest-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _wipe_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_INPUT_KEY, Body=_INPUT.encode("utf-8"))
    role_arn = _job_role(ctx, iam, bucket)
    # fixed-wait: IAM exposes no signal that a new role is assumable before the job reads with it
    time.sleep(10)

    def request(job_name, output_uri):
        return {
            "InputDataConfig": {"S3Uri": f"s3://{bucket}/intake/", "InputFormat": "ONE_DOC_PER_LINE"},
            "OutputDataConfig": {"S3Uri": output_uri},
            "Mode": "ONLY_OFFSETS",
            "DataAccessRoleArn": role_arn,
            "JobName": job_name,
            "LanguageCode": "en",
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        }

    nested_name = ctx.unique_name("sim2real-xsvc-piinest-")
    code, message = _refusal(lambda: comprehend.start_pii_entities_detection_job(
        **request(nested_name, f"s3://{bucket}/intake/findings/")))
    assert (code, message) == (
        "InvalidRequestException",
        "INPUT_S3_URI_INVALID: Input S3 URI cannot be a prefix of Output S3 URI.",
    ), f"an output location under the input prefix gave {(code, message)!r}"

    control_name = ctx.unique_name("sim2real-xsvc-piiside-")
    started = comprehend.start_pii_entities_detection_job(
        **request(control_name, f"s3://{bucket}/findings/"))
    job_id = started["JobId"]
    ctx.on_cleanup(lambda j=job_id: _wind_down(ctx, comprehend, j))
    assert re.fullmatch(r"[0-9a-f]{32}", job_id), (
        f"the accepted start returned a JobId of {len(job_id)} chars, not 32 hex digits"
    )
    assert started["JobStatus"] in ("SUBMITTED", "IN_PROGRESS"), (
        f"the disjoint-output job started as {started['JobStatus']!r}"
    )
    props = _props(comprehend, job_id)
    assert props["OutputDataConfig"]["S3Uri"].startswith(f"s3://{bucket}/findings/"), (
        f"the accepted job writes to {props['OutputDataConfig']['S3Uri']!r}"
    )
    assert props["InputDataConfig"]["S3Uri"] == f"s3://{bucket}/intake/", (
        f"the accepted job reads {props['InputDataConfig']['S3Uri']!r}"
    )
    # the name filter must find the accepted job before its empty answer for the refused name counts
    deadline = time.monotonic() + _cap(ctx, 60.0)
    listed = _named_jobs(comprehend, control_name)
    while listed != [job_id] and time.monotonic() < deadline:
        time.sleep(2)  # a list can trail the job it describes
        listed = _named_jobs(comprehend, control_name)
    assert listed == [job_id], (
        f"listing by the accepted job's name returned {len(listed)} job(s), expected that one job"
    )
    assert _named_jobs(comprehend, nested_name) == [], "a job appeared under the refused name"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
