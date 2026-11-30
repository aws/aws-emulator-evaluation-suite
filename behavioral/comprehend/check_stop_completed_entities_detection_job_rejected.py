"""stop-completed-entities-detection-job-rejected."""
from __future__ import annotations

import io
import json
import tarfile
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-completed-entities-detection-job-rejected"
GROUP = "job-lifecycle"
SERVICES = ["comprehend"]

TERMINAL = ("COMPLETED", "FAILED", "STOPPED")
DOCUMENT = "Maria Garcia flew from Lisbon to Toronto last Tuesday to visit her brother.\n"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; an accepted call is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _gone(undo, *missing):
    """Run ``undo``; only the named not-found codes count as already deleted."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in missing:
            raise


def _make_bucket(ctx, s3):
    name = ctx.unique_name("sim2real-ents-").lower().replace("_", "-")[:63]
    s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def empty_and_delete():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=item["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(lambda: _gone(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _make_reader_role(ctx, iam, bucket):
    """A role Comprehend assumes to read the input prefix and write the output prefix."""
    name = ctx.unique_name("sim2real-ents-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "comprehend.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop():
        _gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-io"), "NoSuchEntity")
        _gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")

    ctx.on_cleanup(drop)
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bucket-io", PolicyDocument=json.dumps(access))
    # fixed-wait: IAM propagation of the role's S3 access has no condition to poll, and a job that
    # starts before it lands fails on its output write instead of being refused.
    time.sleep(20)
    return arn


def _start_once_role_is_usable(start):
    """Start a job, waiting out IAM propagation of a role created moments ago."""
    pause = 2.0
    for attempt in range(8):
        try:
            return start()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
        time.sleep(pause)  # IAM propagation exposes no condition to poll
        pause = min(pause * 2, 15.0)
    raise AssertionError("unreachable")


def _status(comprehend, job_id):
    return comprehend.describe_entities_detection_job(JobId=job_id)[
        "EntitiesDetectionJobProperties"
    ]


def _await_terminal(comprehend, job_id, budget_s):
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        props = _status(comprehend, job_id)
        if props["JobStatus"] in TERMINAL:
            return props
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"job still {props['JobStatus']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _settle_job(comprehend, job_id):
    """Teardown: stop a job still running and wait until it is terminal."""
    props = _status(comprehend, job_id)
    if props["JobStatus"] not in TERMINAL:
        _gone(lambda: comprehend.stop_entities_detection_job(JobId=job_id), "JobNotFoundException")
        _await_terminal(comprehend, job_id, 600.0)


def _output_records(s3, output_uri):
    """Every JSON line of the job's output archive."""
    parsed = urlparse(output_uri)
    assert parsed.scheme == "s3" and parsed.netloc, f"unexpected output location {output_uri!r}"
    blob = s3.get_object(Bucket=parsed.netloc, Key=parsed.path.lstrip("/"))["Body"].read()
    records = []
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
        for member in archive.getmembers():
            if member.isfile():
                text = archive.extractfile(member).read().decode("utf-8")
                records.extend(json.loads(line) for line in text.splitlines() if line.strip())
    return records


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StopEntitiesDetectionJob stops a job in flight, but on a COMPLETED job it is refused with
    InvalidRequestException; the job stays COMPLETED and its output still names the entities.

    Reference: https://docs.aws.amazon.com/comprehend/latest/APIReference/API_StopEntitiesDetectionJob.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    comprehend = ctx.client("comprehend")
    left = ctx.time_left()
    wait_budget_s = min(1500.0, max((left if left is not None else 1500.0) - 60.0, 10.0))

    bucket = _make_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="docs/travel.txt", Body=DOCUMENT.encode())
    role_arn = _make_reader_role(ctx, iam, bucket)

    def start(prefix):
        return comprehend.start_entities_detection_job(
            JobName=ctx.unique_name(prefix),
            LanguageCode="en",
            DataAccessRoleArn=role_arn,
            InputDataConfig={"S3Uri": f"s3://{bucket}/docs/", "InputFormat": "ONE_DOC_PER_LINE"},
            OutputDataConfig={"S3Uri": f"s3://{bucket}/results/"},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["JobId"]

    finishing = _start_once_role_is_usable(lambda: start("sim2real-ents-done-"))
    ctx.on_cleanup(lambda: _settle_job(comprehend, finishing))
    interrupted = start("sim2real-ents-halt-")
    ctx.on_cleanup(lambda: _settle_job(comprehend, interrupted))

    # Positive control: the same Stop call on a job that has not finished is accepted.
    halted = comprehend.stop_entities_detection_job(JobId=interrupted)
    assert halted["JobId"] == interrupted, f"stop answered for another job: {halted!r}"
    assert halted["JobStatus"] in ("STOP_REQUESTED", "STOPPED"), halted
    stopped = _await_terminal(comprehend, interrupted, wait_budget_s)
    assert stopped["JobStatus"] == "STOPPED", f"the stopped job ended {stopped['JobStatus']!r}"

    done = _await_terminal(comprehend, finishing, wait_budget_s)
    assert done["JobStatus"] == "COMPLETED", f"job ended {done['JobStatus']!r}: {done.get('Message')!r}"

    code, message = _refusal(lambda: comprehend.stop_entities_detection_job(JobId=finishing))
    assert (code, message) == ("InvalidRequestException", "Job is already in terminal state."), (
        f"stopping a COMPLETED job answered {code!r} {message!r}"
    )

    after = _status(comprehend, finishing)
    assert after["JobStatus"] == "COMPLETED", f"the refused stop moved the job to {after['JobStatus']!r}"

    records = _output_records(s3, after["OutputDataConfig"]["S3Uri"])
    assert len(records) == 1, f"expected one output line for one input line, got {records!r}"
    entities = records[0]["Entities"]
    assert entities, f"the completed job found no entities in {DOCUMENT!r}"
    for entity in entities:
        span = DOCUMENT[entity["BeginOffset"]:entity["EndOffset"]]
        assert span == entity["Text"], f"offsets of {entity!r} select {span!r}"
    people = [e["Text"] for e in entities if e["Type"] == "PERSON"]
    assert "Maria Garcia" in people, f"the traveller's name is not among the PERSON entities {people!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
