"""create-job-input-with-generator-and-file-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-job-input-with-generator-and-file-rejected"
GROUP = "job-submission"
SERVICES = ["mediaconvert"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises, quoting it."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but it was accepted: {answer!r}")


def _role(ctx, bucket: str) -> str:
    """A role MediaConvert assumes, scoped to reading and writing the check's own bucket."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-mcgen-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "mediaconvert.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    scope = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bucket-scope", PolicyDocument=json.dumps(scope))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-scope"), "NoSuchEntity")
    )
    return arn


def _settings(source: dict, destination: str) -> dict:
    """A single-input job writing one 320x240 H.264 MP4 under ``destination``."""
    return {
        "Inputs": [source],
        "OutputGroups": [
            {
                "Name": "File Group",
                "OutputGroupSettings": {
                    "Type": "FILE_GROUP_SETTINGS",
                    "FileGroupSettings": {"Destination": destination},
                },
                "Outputs": [
                    {
                        "ContainerSettings": {"Container": "MP4"},
                        "VideoDescription": {
                            "Width": 320,
                            "Height": 240,
                            "CodecSettings": {
                                "Codec": "H_264",
                                "H264Settings": {
                                    "RateControlMode": "QVBR",
                                    "QvbrSettings": {"QvbrQualityLevel": 4},
                                    "MaxBitrate": 800000,
                                    "FramerateControl": "SPECIFIED",
                                    "FramerateNumerator": 25,
                                    "FramerateDenominator": 1,
                                },
                            },
                        },
                    }
                ],
            }
        ],
    }


def _accepted(mc, **request) -> dict:
    """CreateJob, retried a bounded number of times while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            return mc.create_job(**request)["Job"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ForbiddenException" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2**attempt, 10.0))
    raise AssertionError("unreachable")


def _cancel_queue_jobs(mc, queue: str) -> None:
    """Cancel every job still held on ``queue``, including one a wrongly accepted call made."""
    live = ("SUBMITTED", "PROGRESSING")
    held = [
        j["Id"]
        for page in mc.get_paginator("list_jobs").paginate(Queue=queue)
        for j in page.get("Jobs", [])
        if j["Status"] in live
    ]
    for job_id in held:
        try:
            mc.cancel_job(Id=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException":
                raise
    deadline = time.monotonic() + 90.0
    for job_id in held:
        while mc.get_job(Id=job_id)["Job"]["Status"] in live:
            if time.monotonic() > deadline:
                raise AssertionError("a held job was not terminal 90 s after CancelJob")
            time.sleep(2.0)


def _drop_queue(mc, name: str) -> None:
    """DeleteQueue, retried with backoff while the queue still counts a canceled job as live."""
    for attempt in range(8):
        try:
            mc.delete_queue(Name=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "ConflictException" or attempt == 7:
                raise
        time.sleep(min(2.0 * 2**attempt, 10.0))


def _queue_job_ids(ctx, mc, queue: str, want: set) -> set:
    """ListJobs on ``queue``, every page, polled until it lists exactly ``want``."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        ids = {
            j["Id"]
            for page in mc.get_paginator("list_jobs").paginate(Queue=queue)
            for j in page.get("Jobs", [])
        }
        if ids == want or time.monotonic() > deadline:
            return ids
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateJob refuses an input that names both a video generator and an input file, and no job
    reaches the queue; the same input with the generator alone is accepted and is the queue's only job.

    Reference: https://docs.aws.amazon.com/mediaconvert/latest/ug/video-generator.html
    """
    mc = ctx.client("mediaconvert")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-mcgen-").lower()
    where = {} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    role_arn = _role(ctx, bucket)

    # A paused queue holds the accepted job in SUBMITTED, so it never transcodes or bills.
    queue = ctx.unique_name("sim2real-mcgen-")
    mc.create_queue(Name=queue, Status="PAUSED", Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_queue(mc, queue))
    ctx.on_cleanup(lambda: _cancel_queue_jobs(mc, queue))

    generator = {"VideoGenerator": {"Duration": 1000}}
    destination = f"s3://{bucket}/out/"
    held = _accepted(
        mc, Role=role_arn, Queue=queue, Settings=_settings(generator, destination), Tags={"sim2real": CHECK}
    )
    assert isinstance(held.get("Id"), str) and re.fullmatch(r"\d{13}-[a-z0-9]{6}", held["Id"]), (
        f"CreateJob answered job id {held.get('Id')!r}, not 13 digits, a hyphen and 6 lowercase alphanumerics"
    )
    assert held["Status"] == "SUBMITTED", f"a job on a paused queue was answered {held['Status']!r}"

    both = dict(generator, FileInput=f"s3://{bucket}/in/source.mp4")
    code, message = _refusal(
        lambda: mc.create_job(
            Role=role_arn, Queue=queue, Settings=_settings(both, destination), Tags={"sim2real": CHECK}
        )
    )
    assert code == "BadRequestException", f"an input with a generator and a file was refused with {code!r}"
    expected = (
        "/inputs/0: You specified both Video generator and Input file, but only one can be specified. "
        "To resolve: Remove Video generator, or remove Input file, and resubmit your job."
    )
    assert message == expected, f"the refusal said {message!r}, not {expected!r}"

    listed = _queue_job_ids(ctx, mc, queue, {held["Id"]})
    assert listed == {held["Id"]}, (
        f"the queue lists {len(listed)} jobs after one accepted and one refused CreateJob; expected only the accepted one"
    )
    assert mc.get_job(Id=held["Id"])["Job"]["Status"] == "SUBMITTED", "the held job left SUBMITTED on a paused queue"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
