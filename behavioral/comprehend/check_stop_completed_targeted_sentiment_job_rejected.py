"""stop-completed-targeted-sentiment-job-rejected."""
from __future__ import annotations

import io
import json
import tarfile
import time
from urllib.parse import urlparse

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "stop-completed-targeted-sentiment-job-rejected"
GROUP = "state-machine"
SERVICES = ["comprehend"]

_REVIEW = "John Doe loved the soup at AnyCompany, but the dessert was awful.\n"
_TERMINAL = ("COMPLETED", "FAILED", "STOPPED")


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A targeted-sentiment job that reached COMPLETED writes the mentions synchronous detection
    returns; stopping it is refused with InvalidRequestException and the job stays COMPLETED.

    Reference: https://docs.aws.amazon.com/comprehend/latest/APIReference/API_StopTargetedSentimentDetectionJob.html
    """
    s3 = ctx.client("s3")
    nlp = ctx.client("comprehend")

    store = ctx.unique_name("sim2real-tsent-").lower()
    params = {"Bucket": store}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=store: _empty_then_delete(s3, b))
    s3.put_bucket_tagging(Bucket=store, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=store, Key="reviews/one.txt", Body=_REVIEW.encode())

    role = _access_role(ctx, store)

    def start():
        return nlp.start_targeted_sentiment_detection_job(
            JobName=ctx.unique_name("sim2real-tsent-"),
            LanguageCode="en",
            DataAccessRoleArn=role,
            InputDataConfig={"S3Uri": f"s3://{store}/reviews/", "InputFormat": "ONE_DOC_PER_LINE"},
            OutputDataConfig={"S3Uri": f"s3://{store}/results/"},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["JobId"]

    job = _start_once_role_visible(start)
    ctx.on_cleanup(lambda j=job: _settle(ctx, nlp, j))

    final = _settle(ctx, nlp, job)
    assert final["JobStatus"] == "COMPLETED", (
        f"job settled as {final['JobStatus']!r} ({final.get('Message')!r}), expected COMPLETED"
    )

    # Positive control: the batch result agrees with the synchronous answer for the same review.
    batch = _archived_mentions(s3, final["OutputDataConfig"]["S3Uri"])
    sync = nlp.detect_targeted_sentiment(Text=_REVIEW, LanguageCode="en")["Entities"]
    want = sorted(
        (m["BeginOffset"], m["EndOffset"], m["Text"], m["MentionSentiment"]["Sentiment"])
        for e in sync
        for m in e["Mentions"]
    )
    assert want, f"synchronous detection returned no mentions for {_REVIEW!r}"
    assert batch == want, f"job mentions {batch!r} differ from synchronous mentions {want!r}"

    try:
        accepted = nlp.stop_targeted_sentiment_detection_job(JobId=job)
    except ClientError as exc:
        err = exc.response["Error"]
    else:
        raise AssertionError(f"stop on a COMPLETED job succeeded: {accepted!r}")
    assert err["Code"] == "InvalidRequestException", f"refusal code was {err['Code']!r}"
    assert err.get("Message") == "Job is already in terminal state.", (
        f"refusal message was {err.get('Message')!r}"
    )

    again = nlp.describe_targeted_sentiment_detection_job(JobId=job)[
        "TargetedSentimentDetectionJobProperties"
    ]
    assert again["JobStatus"] == "COMPLETED", f"job status became {again['JobStatus']!r}"
    assert again["EndTime"] == final["EndTime"], (
        f"EndTime moved from {final['EndTime']!r} to {again['EndTime']!r} after the refused stop"
    )


def _access_role(ctx, store):
    """Role trusted by Comprehend for this account, reading reviews/ and writing results/."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-tsent-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "comprehend.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    created = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=role_name: _remove_role(iam, n))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{store}"},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{store}/reviews/*"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{store}/results/*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="review-io", PolicyDocument=json.dumps(grants))
    # fixed-wait: IAM propagation; No API reports when a new role and its policy take effect; the start retries as well.
    time.sleep(10)
    return created["Role"]["Arn"]


def _start_once_role_visible(start):
    """Call start(); a refusal naming the role while IAM propagates is retried up to 8 times."""
    attempt = 0
    while True:
        try:
            return start()
        except ClientError as exc:
            err = exc.response["Error"]
            names_role = "role" in err.get("Message", "").lower()
            transient = err["Code"] in ("AccessDeniedException", "InvalidRequestException")
            attempt += 1
            if not (transient and names_role) or attempt >= 8:
                raise
            time.sleep(min(2 ** attempt, 20))


def _settle(ctx, nlp, job):
    """Read the job until it is terminal, within the time the runner still allows."""
    remaining = ctx.time_left()
    stop_at = time.monotonic() + max(30.0, (1500.0 if remaining is None else remaining) - 30.0)
    pause = 2.0
    while True:
        props = nlp.describe_targeted_sentiment_detection_job(JobId=job)[
            "TargetedSentimentDetectionJobProperties"
        ]
        if props["JobStatus"] in _TERMINAL:
            return props
        if time.monotonic() > stop_at:
            raise AssertionError(f"job was still {props['JobStatus']!r} at the end of its wait")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _archived_mentions(s3, uri):
    """Sorted (begin, end, text, sentiment) of every mention in the job's output.tar.gz."""
    loc = urlparse(uri)
    assert loc.scheme == "s3" and loc.netloc, f"unexpected output location {uri!r}"
    data = s3.get_object(Bucket=loc.netloc, Key=loc.path.lstrip("/"))["Body"].read()
    rows = []
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        files = [m for m in tar.getmembers() if m.isfile()]
        assert files, f"no file inside the archive at {uri!r}"
        for member in files:
            for raw in tar.extractfile(member).read().decode().splitlines():
                if not raw.strip():
                    continue
                for entity in json.loads(raw)["Entities"]:
                    rows.extend(
                        (m["BeginOffset"], m["EndOffset"], m["Text"], m["MentionSentiment"]["Sentiment"])
                        for m in entity["Mentions"]
                    )
    return sorted(rows)


def _empty_then_delete(s3, store):
    """Remove all objects and the bucket; NoSuchBucket alone is treated as already deleted."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=store):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=store, Key=item["Key"])
        s3.delete_bucket(Bucket=store)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _remove_role(iam, role_name):
    """Detach the inline policy, then delete the role; NoSuchEntity alone means already gone."""
    try:
        iam.delete_role_policy(RoleName=role_name, PolicyName="review-io")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=role_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
