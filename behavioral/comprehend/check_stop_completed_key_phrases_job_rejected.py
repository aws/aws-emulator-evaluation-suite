"""stop-completed-key-phrases-job-rejected."""
from __future__ import annotations

import io
import json
import tarfile
import time
from urllib.parse import urlparse

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "stop-completed-key-phrases-job-rejected"
GROUP = "state-machine"
SERVICES = ["comprehend"]

_TEXT = "Jane Doe repaired the wooden bridge over the quiet river.\n"
_PROPAGATION_CODES = ("AccessDeniedException", "InvalidRequestException")


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A key-phrases job that reached COMPLETED writes the phrases synchronous detection finds; a
    stop request on it is refused with InvalidRequestException and leaves the job COMPLETED.

    Reference: https://docs.aws.amazon.com/comprehend/latest/APIReference/API_StopKeyPhrasesDetectionJob.html
    """
    s3 = ctx.client("s3")
    comprehend = ctx.client("comprehend")

    bucket = ctx.unique_name("sim2real-kp-stop-").lower()
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(lambda b=bucket: _purge_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="in/doc.txt", Body=_TEXT.encode())

    role_arn = _job_role(ctx, bucket)

    job_name = ctx.unique_name("sim2real-kp-stop-")
    job_id = _start_with_propagation_retry(
        lambda: comprehend.start_key_phrases_detection_job(
            JobName=job_name,
            LanguageCode="en",
            DataAccessRoleArn=role_arn,
            InputDataConfig={"S3Uri": f"s3://{bucket}/in/", "InputFormat": "ONE_DOC_PER_LINE"},
            OutputDataConfig={"S3Uri": f"s3://{bucket}/out/"},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["JobId"]
    )
    ctx.on_cleanup(lambda j=job_id: _await_terminal(ctx, comprehend, j))

    done = _await_terminal(ctx, comprehend, job_id)
    assert done["JobStatus"] == "COMPLETED", (
        f"job ended {done['JobStatus']!r} with {done.get('Message')!r}, expected COMPLETED"
    )

    # Positive control: the completed job's output matches synchronous detection of the same text.
    written = _job_phrases(s3, done["OutputDataConfig"]["S3Uri"])
    direct = comprehend.detect_key_phrases(Text=_TEXT, LanguageCode="en")["KeyPhrases"]
    expected = sorted((p["BeginOffset"], p["EndOffset"], p["Text"]) for p in direct)
    assert expected, f"synchronous detection found no key phrases in {_TEXT!r}"
    assert written == expected, f"job output phrases {written!r}, synchronous phrases {expected!r}"

    try:
        answer = comprehend.stop_key_phrases_detection_job(JobId=job_id)
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    else:
        raise AssertionError(f"stopping a COMPLETED job was accepted: {answer!r}")
    assert code == "InvalidRequestException", f"stop on a COMPLETED job answered {code!r}"
    assert message == "Job is already in terminal state.", f"refusal message was {message!r}"

    after = comprehend.describe_key_phrases_detection_job(JobId=job_id)[
        "KeyPhrasesDetectionJobProperties"
    ]
    assert after["JobStatus"] == "COMPLETED", f"refused stop moved the job to {after['JobStatus']!r}"
    assert after["EndTime"] == done["EndTime"], (
        f"refused stop changed EndTime from {done['EndTime']!r} to {after['EndTime']!r}"
    )


def _job_role(ctx, bucket):
    """A role Comprehend assumes for this account only, reading in/ and writing out/ of the bucket."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-kp-stop-")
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
    ctx.on_cleanup(lambda n=name: _drop_role(iam, n))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/in/*"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/out/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="job-data", PolicyDocument=json.dumps(access))
    # fixed-wait: IAM propagation; IAM exposes no condition for a new role becoming usable; the start below also retries.
    time.sleep(10)
    return arn


def _start_with_propagation_retry(start):
    """Start the job, retrying a refusal that names the role while IAM propagates (at most 8 tries)."""
    for attempt in range(8):
        try:
            return start()
        except ClientError as exc:
            err = exc.response["Error"]
            wording = err.get("Message", "").lower()
            if err["Code"] not in _PROPAGATION_CODES or "role" not in wording or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _await_terminal(ctx, comprehend, job_id):
    """Poll the job until COMPLETED, FAILED or STOPPED, bounded by the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, (left if left is not None else 1500.0) - 30.0)
    delay = 2.0
    while True:
        props = comprehend.describe_key_phrases_detection_job(JobId=job_id)[
            "KeyPhrasesDetectionJobProperties"
        ]
        if props["JobStatus"] in ("COMPLETED", "FAILED", "STOPPED"):
            return props
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {props['JobStatus']!r} when the wait ran out")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _job_phrases(s3, output_uri):
    """(begin, end, text) of every key phrase in the job's output archive, sorted."""
    where = urlparse(output_uri)
    assert where.scheme == "s3", f"output location {output_uri!r} is not an s3 URI"
    blob = s3.get_object(Bucket=where.netloc, Key=where.path.lstrip("/"))["Body"].read()
    found = []
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
        members = [m for m in archive.getmembers() if m.isfile()]
        assert members, f"output archive at {output_uri!r} holds no files"
        for member in members:
            for line in archive.extractfile(member).read().decode().splitlines():
                if line.strip():
                    record = json.loads(line)
                    found.extend(
                        (p["BeginOffset"], p["EndOffset"], p["Text"]) for p in record["KeyPhrases"]
                    )
    return sorted(found)


def _purge_bucket(s3, bucket):
    """Delete every object, then the bucket; only NoSuchBucket means it is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_role(iam, name):
    """Remove the inline policy and the role; only NoSuchEntity means it is already gone."""
    for undo in (
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="job-data"),
        lambda: iam.delete_role(RoleName=name),
    ):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
