"""targeted-sentiment-job-submits-and-writes-through-its-access-role."""
from __future__ import annotations

import io
import json
import re
import tarfile
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "targeted-sentiment-job-submits-and-writes-through-its-access-role"
GROUP = "access-role"
SERVICES = ["comprehend", "iam"]

_LINES = [
    "The barista at the corner cafe was cheerful, though the espresso tasted burnt.\n",
    "Our hotel room in Lisbon was spotless and the receptionist was wonderfully kind.\n",
]
_ENDED = {"COMPLETED", "FAILED", "STOPPED"}
_POLICY = "job-io"
_JOB_BUDGET_S = 1200.0
_STOP_BUDGET_S = 600.0


def _teardown(undo, *gone):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _left(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(30.0, min(want, left - 60.0))


def _drain_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, name):
    try:
        iam.delete_role_policy(RoleName=name, PolicyName=_POLICY)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=name)


def _job_props(nlp, job_id):
    return nlp.describe_targeted_sentiment_detection_job(JobId=job_id)[
        "TargetedSentimentDetectionJobProperties"
    ]


def _until_ended(nlp, job_id, budget_s):
    """Describe the job until it reaches a terminal status."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        props = _job_props(nlp, job_id)
        if props["JobStatus"] in _ENDED:
            return props
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {props['JobStatus']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _finish(ctx, nlp, job_id):
    props = _job_props(nlp, job_id)
    if props["JobStatus"] not in _ENDED and props["JobStatus"] != "STOP_REQUESTED":
        nlp.stop_targeted_sentiment_detection_job(JobId=job_id)
    _until_ended(nlp, job_id, _left(ctx, _STOP_BUDGET_S))


def _mention_texts(s3, uri):
    """Every mention text in the job's output archive, per input line number."""
    loc = urlparse(uri)
    blob = s3.get_object(Bucket=loc.netloc, Key=loc.path.lstrip("/"))["Body"].read()
    found = {}
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            for raw in archive.extractfile(member).read().decode("utf-8").splitlines():
                if raw.strip():
                    row = json.loads(raw)
                    found[row["Line"]] = sorted(
                        m["Text"] for e in row["Entities"] for m in e["Mentions"]
                    )
    return found


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """StartTargetedSentimentDetectionJob answers SUBMITTED with a JobId and the JobArn naming it;
    describe echoes the passed role, and the job writes under the role's put prefix an archive of
    the mentions sync detection finds per line. Role enforcement itself is not asserted.

    Reference: https://docs.aws.amazon.com/comprehend/latest/APIReference/API_StartTargetedSentimentDetectionJob.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    nlp = ctx.client("comprehend")

    bucket = ctx.unique_name("sim2real-xsvc-tsa-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drain_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="in/reviews.txt", Body="".join(_LINES).encode("utf-8"))

    role_name = ctx.unique_name("sim2real-xsvc-tsa-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "comprehend.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda n=role_name: _drop_role(iam, n), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/in/*"},
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/out/*"},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY, PolicyDocument=json.dumps(access))
    # fixed-wait: IAM propagation; no API reports when a new role's policy is usable by Comprehend.
    time.sleep(15)

    started = None
    for attempt in range(6):
        try:
            started = nlp.start_targeted_sentiment_detection_job(
                JobName=ctx.unique_name("sim2real-xsvc-tsa-"),
                LanguageCode="en",
                DataAccessRoleArn=role["Arn"],
                InputDataConfig={"S3Uri": f"s3://{bucket}/in/", "InputFormat": "ONE_DOC_PER_LINE"},
                OutputDataConfig={"S3Uri": f"s3://{bucket}/out/"},
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            # A role IAM has not yet propagated is refused naming the role; nothing else retries.
            err = exc.response["Error"]
            if err["Code"] != "InvalidRequestException" or "role" not in err.get(
                    "Message", "").lower() or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    job_id = started["JobId"]
    ctx.on_cleanup(lambda j=job_id: _finish(ctx, nlp, j))

    assert started["JobStatus"] == "SUBMITTED", (
        f"the start answered JobStatus {started.get('JobStatus')!r}, expected 'SUBMITTED'"
    )
    assert re.fullmatch(r"[0-9a-f]{32}", job_id), f"JobId has an unexpected form ({len(job_id)} chars)"
    want_arn = (f"arn:aws:comprehend:{ctx.region}:{ctx.account}:"
                f"targeted-sentiment-detection-job/{job_id}")
    assert started["JobArn"] == want_arn, (
        f"JobArn {started['JobArn']!r} does not name the job in this account and Region"
    )

    final = _until_ended(nlp, job_id, _left(ctx, _JOB_BUDGET_S))
    assert final["JobStatus"] == "COMPLETED", (
        f"job ended {final['JobStatus']!r} with message {final.get('Message')!r}"
    )
    assert (final["JobArn"], final["DataAccessRoleArn"]) == (want_arn, role["Arn"]), (
        f"describe reads JobArn {final['JobArn']!r} and role {final['DataAccessRoleArn']!r}"
    )
    out_uri = final["OutputDataConfig"]["S3Uri"]
    assert out_uri.startswith(f"s3://{bucket}/out/") and job_id in out_uri, (
        f"output location {out_uri!r} is not under the configured prefix for this job"
    )

    written = _mention_texts(s3, out_uri)
    expected = {
        n: sorted(m["Text"] for e in nlp.detect_targeted_sentiment(
            Text=line, LanguageCode="en")["Entities"] for m in e["Mentions"])
        for n, line in enumerate(_LINES)
    }
    assert all(expected.values()), f"synchronous detection found no mentions: {expected!r}"
    assert written == expected, f"the job wrote mentions {written!r}, sync detection gives {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
