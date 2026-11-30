"""start-key-phrases-detection-job-input-prefix-of-output-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-key-phrases-detection-job-input-prefix-of-output-rejected"
GROUP = "job-input-validation"
SERVICES = ["comprehend", "iam", "s3"]

_LINES = [
    "The harbour ferry now leaves every twenty minutes during the summer season.",
    "Local bakeries reported strong demand for rye bread after the autumn festival.",
    "A new cycling path connects the railway station with the university campus.",
    "Volunteers planted three hundred oak saplings along the river embankment.",
    "The city library extended its weekend opening hours for exam preparation.",
    "Farmers expect a late apple harvest because of the cold and rainy spring.",
    "Engineers replaced the old wooden footbridge with a steel and glass span.",
    "The orchestra will perform two concerts in the restored town hall in May.",
]
_TERMINAL = {"COMPLETED", "FAILED", "STOPPED"}


def _error(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected the request to be refused, but it was accepted: {result!r}")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, s3):
    bucket = ctx.unique_name("sim2real-behav-kpj-").lower()[:63]
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _make_role(ctx, iam, bucket):
    name = ctx.unique_name("sim2real-behav-kpj-role-")[:64]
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
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bucket-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-access"), "NoSuchEntity"
    ))
    return arn


def _start_once_role_usable(start):
    """Start the job, retrying only while a just-created role is not yet assumable by the service."""
    delay = 2.0
    for attempt in range(10):
        try:
            return start()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)
    raise AssertionError("unreachable")


def _jobs_named(comprehend, job_name):
    found = []
    token = None
    while True:
        kwargs = {"Filter": {"JobName": job_name}}
        if token:
            kwargs["NextToken"] = token
        page = comprehend.list_key_phrases_detection_jobs(**kwargs)
        found.extend(page["KeyPhrasesDetectionJobPropertiesList"])
        token = page.get("NextToken")
        if not token:
            return found


def _poll_listed(comprehend, job_name, budget_s=60.0):
    """JobIds a JobName filter lists, polled until the listing shows at least one."""
    deadline = time.monotonic() + budget_s
    while True:
        ids = [j["JobId"] for j in _jobs_named(comprehend, job_name)]
        if ids or time.monotonic() > deadline:
            return ids
        time.sleep(2)


def _stop_and_settle(ctx, comprehend, job_id):
    """Stop the job if it still runs and wait until it reaches a terminal status."""
    try:
        comprehend.stop_key_phrases_detection_job(JobId=job_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("InvalidRequestException", "JobNotFoundException"):
            raise
    deadline = time.monotonic() + max(60.0, min(900.0, (ctx.time_left() or 900.0) - 30.0))
    while True:
        props = comprehend.describe_key_phrases_detection_job(JobId=job_id)[
            "KeyPhrasesDetectionJobProperties"
        ]
        if props["JobStatus"] in _TERMINAL:
            return props["JobStatus"]
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {props['JobStatus']!r} when its wait ran out")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartKeyPhrasesDetectionJob whose input S3 URI is a prefix of its output S3 URI is refused
    with InvalidRequestException and creates no job; a disjoint output location starts one.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    comprehend = ctx.client("comprehend")

    bucket = _make_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="input/docs.txt", Body=("\n".join(_LINES) + "\n").encode())
    role_arn = _make_role(ctx, iam, bucket)

    def _start(job_name, output_uri):
        return comprehend.start_key_phrases_detection_job(
            JobName=job_name,
            LanguageCode="en",
            DataAccessRoleArn=role_arn,
            InputDataConfig={"S3Uri": f"s3://{bucket}/input/", "InputFormat": "ONE_DOC_PER_LINE"},
            OutputDataConfig={"S3Uri": output_uri},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    good_name = ctx.unique_name("sim2real-kpj-ok-")
    started = _start_once_role_usable(lambda: _start(good_name, f"s3://{bucket}/results/"))
    job_id = started["JobId"]
    ctx.on_cleanup(lambda: _stop_and_settle(ctx, comprehend, job_id))

    # The one change: the output location sits under the input location.
    bad_name = ctx.unique_name("sim2real-kpj-overlap-")
    code, message = _error(lambda: _start(bad_name, f"s3://{bucket}/input/results/"))
    expected = "INPUT_S3_URI_INVALID: Input S3 URI cannot be a prefix of Output S3 URI."
    assert (code, message) == ("InvalidRequestException", expected), (
        f"expected InvalidRequestException {expected!r}, got {code!r} {message!r}"
    )

    refused = _jobs_named(comprehend, bad_name)
    assert refused == [], f"the refused request left {len(refused)} job(s) behind: {refused!r}"
    listed = _poll_listed(comprehend, good_name)
    assert listed == [job_id], f"the accepted request lists jobs {listed!r}, expected only its own"
    props = comprehend.describe_key_phrases_detection_job(JobId=job_id)[
        "KeyPhrasesDetectionJobProperties"
    ]
    assert props["InputDataConfig"]["S3Uri"] == f"s3://{bucket}/input/", (
        f"accepted job reads from {props['InputDataConfig']['S3Uri']!r}"
    )

    _stop_and_settle(ctx, comprehend, job_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
