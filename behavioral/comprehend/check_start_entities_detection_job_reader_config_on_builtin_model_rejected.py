"""start-entities-detection-job-reader-config-on-builtin-model-rejected."""
from __future__ import annotations

import io
import json
import tarfile
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-entities-detection-job-reader-config-on-builtin-model-rejected"
GROUP = "async-analysis"
SERVICES = ["comprehend"]

_DOCUMENT = "Jane Doe flew from Seattle to Paris on Monday.\n"
_REFUSAL = (
    "ENTITY_RECOGNIZER_INVALID_INPUT: DocumentReaderConfig field is only valid for "
    "Entity Recognizer trained with Semi-Structured documents."
)
_TERMINAL = ("COMPLETED", "FAILED", "STOPPED")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the job start to be refused, but it was accepted: {result!r}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _job_status(comprehend, job_id: str) -> dict:
    return comprehend.describe_entities_detection_job(JobId=job_id)["EntitiesDetectionJobProperties"]


def _wait_terminal(ctx, comprehend, job_id: str, cap_s: float) -> dict:
    """Poll the job until it reaches a terminal status, bounded by the runner's time left."""
    left = ctx.time_left()
    budget_s = min(cap_s, left - 30) if left else cap_s
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        props = _job_status(comprehend, job_id)
        if props["JobStatus"] in _TERMINAL:
            return props
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"job still {props['JobStatus']!r} after {budget_s:.0f}s; expected a terminal status"
            )
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _stop_and_wait(ctx, comprehend, job_id: str) -> None:
    """Stop the job unless it already finished, then wait until it is terminal."""
    if _job_status(comprehend, job_id)["JobStatus"] not in _TERMINAL:
        _teardown(
            lambda: comprehend.stop_entities_detection_job(JobId=job_id), "JobNotFoundException"
        )()
        _wait_terminal(ctx, comprehend, job_id, cap_s=600.0)


def _start_once_role_usable(start):
    """Start the job, retrying while the freshly created role is not yet assumable."""
    delay = 2.0
    for attempt in range(8):
        try:
            return start()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _grant_bucket(s3, bucket: str, policy: str) -> None:
    """Attach the bucket policy, retrying while S3 cannot yet resolve the new role principal."""
    delay = 2.0
    for attempt in range(8):
        try:
            s3.put_bucket_policy(Bucket=bucket, Policy=policy)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "MalformedPolicy" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)


def _jobs_named(comprehend, name: str) -> list[dict]:
    jobs: list[dict] = []
    kwargs: dict = {"Filter": {"JobName": name}}
    while True:
        page = comprehend.list_entities_detection_jobs(**kwargs)
        jobs.extend(page["EntitiesDetectionJobPropertiesList"])
        if not page.get("NextToken"):
            return jobs
        kwargs["NextToken"] = page["NextToken"]


def _output_entities(s3, output_uri: str) -> list[dict]:
    """Every entity in the job's output archive, one JSON line per input document."""
    parsed = urlparse(output_uri)
    assert parsed.scheme == "s3" and parsed.netloc, f"output URI is not an s3 URI: {output_uri!r}"
    blob = s3.get_object(Bucket=parsed.netloc, Key=parsed.path.lstrip("/"))["Body"].read()
    entities: list[dict] = []
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            for line in archive.extractfile(member).read().decode().splitlines():
                if line.strip():
                    entities.extend(json.loads(line).get("Entities", []))
    return entities


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An entities job for the built-in model is refused with InvalidRequestException when its input
    carries a DocumentReaderConfig, and no job of that name exists; the same job without it runs to
    COMPLETED and writes the entities it found to the output location."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    comprehend = ctx.client("comprehend")

    bucket = ctx.unique_name("sim2real-behav-cmpent-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="input/doc.txt", Body=_DOCUMENT.encode())

    role_name = ctx.unique_name("sim2real-behav-cmpent-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "comprehend.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="job-data", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="job-data"), "NoSuchEntity"
    ))
    # The bucket grants the role too: the job checks its output access when it runs, and a bucket
    # policy holds as soon as S3 accepts it, while a fresh role policy may not yet.
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": role_arn},
             "Action": ["s3:GetObject", "s3:PutObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Principal": {"AWS": role_arn},
             "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }
    _grant_bucket(s3, bucket, json.dumps(grant))
    # fixed-wait: IAM propagation exposes no condition to poll; the start below still retries.
    time.sleep(10)

    def request(job_name: str, **input_extra) -> dict:
        return {
            "JobName": job_name,
            "InputDataConfig": {
                "S3Uri": f"s3://{bucket}/input/",
                "InputFormat": "ONE_DOC_PER_LINE",
                **input_extra,
            },
            "OutputDataConfig": {"S3Uri": f"s3://{bucket}/output/"},
            "DataAccessRoleArn": role_arn,
            "LanguageCode": "en",
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        }

    # Positive control: the plain request is accepted.
    control_name = ctx.unique_name("sim2real-behav-cmpent-ok-")
    started = _start_once_role_usable(
        lambda: comprehend.start_entities_detection_job(**request(control_name))
    )
    job_id = started["JobId"]
    ctx.on_cleanup(lambda: _stop_and_wait(ctx, comprehend, job_id))
    assert started["JobStatus"] in ("SUBMITTED", "IN_PROGRESS", "COMPLETED"), (
        f"accepted job started in {started['JobStatus']!r}"
    )

    # The one broken thing: a reader configuration on a job using the built-in model.
    refused_name = ctx.unique_name("sim2real-behav-cmpent-bad-")
    reader = {
        "DocumentReadAction": "TEXTRACT_DETECT_DOCUMENT_TEXT",
        "DocumentReadMode": "SERVICE_DEFAULT",
    }
    got = _refusal(lambda: comprehend.start_entities_detection_job(
        **request(refused_name, DocumentReaderConfig=reader)
    ))
    assert got == ("InvalidRequestException", _REFUSAL), (
        f"expected ('InvalidRequestException', {_REFUSAL!r}), got {got!r}"
    )

    refused_jobs = _jobs_named(comprehend, refused_name)
    assert refused_jobs == [], f"the refused request left {len(refused_jobs)} job(s): {refused_jobs!r}"

    props = _wait_terminal(ctx, comprehend, job_id, cap_s=1200.0)
    assert props["JobStatus"] == "COMPLETED", (
        f"control job ended {props['JobStatus']!r}: {props.get('Message')!r}"
    )
    listed = [j["JobId"] for j in _jobs_named(comprehend, control_name)]
    assert listed == [job_id], f"listing by the control job's name returned {len(listed)} job(s)"

    found = {(e["Text"], e["Type"]) for e in _output_entities(s3, props["OutputDataConfig"]["S3Uri"])}
    for expected in (("Jane Doe", "PERSON"), ("Seattle", "LOCATION"), ("Paris", "LOCATION")):
        assert expected in found, f"output entities {sorted(found)!r} lack {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
