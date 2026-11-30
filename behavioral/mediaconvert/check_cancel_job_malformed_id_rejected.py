"""cancel-job-malformed-id-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-job-malformed-id-rejected"
GROUP = "validation"
SERVICES = ["mediaconvert"]

_TERMINAL = ("COMPLETE", "ERROR", "CANCELED")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-mcm-src-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _make_role(ctx, iam, bucket: str) -> str:
    """A role MediaConvert assumes, able to read and list only the check's bucket."""
    name = ctx.unique_name("sim2real-mcm-role-")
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
    access = {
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
    iam.put_role_policy(RoleName=name, PolicyName="bucket-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-access"), "NoSuchEntity"
        )
    )
    return arn


def _settings(bucket: str) -> dict:
    return {
        "Inputs": [{"FileInput": f"s3://{bucket}/never-uploaded.mov"}],
        "OutputGroups": [
            {
                "OutputGroupSettings": {
                    "Type": "FILE_GROUP_SETTINGS",
                    "FileGroupSettings": {"Destination": f"s3://{bucket}/rendered/"},
                },
                "Outputs": [
                    {
                        "ContainerSettings": {"Container": "MP4"},
                        "VideoDescription": {
                            "CodecSettings": {
                                "Codec": "H_264",
                                "H264Settings": {
                                    "RateControlMode": "QVBR",
                                    "QvbrSettings": {"QvbrQualityLevel": 6},
                                    "MaxBitrate": 1500000,
                                },
                            }
                        },
                    }
                ],
            }
        ],
    }


def _submit(mc, **kwargs) -> dict:
    """CreateJob, retried while the new role is not yet assumable by MediaConvert."""
    for attempt in range(10):
        try:
            return mc.create_job(**kwargs)["Job"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ForbiddenException" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 10))
    raise AssertionError("unreachable")


def _settle(mc, job_id: str) -> None:
    """Cancel the job if it is still live and wait until it is terminal."""
    try:
        mc.cancel_job(Id=job_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
        return
    deadline = time.monotonic() + 30
    while mc.get_job(Id=job_id)["Job"]["Status"] not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"job {job_id} did not reach a terminal status during cleanup")
        time.sleep(2)


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _status(mc, job_id: str) -> str:
    return mc.get_job(Id=job_id)["Job"]["Status"]


def _held_job(ctx, mc) -> str:
    """A job parked SUBMITTED on a PAUSED queue the check owns."""
    bucket = _make_bucket(ctx, ctx.client("s3"))
    role_arn = _make_role(ctx, ctx.client("iam"), bucket)
    queue_name = ctx.unique_name("sim2real-mcm-queue-")
    mc.create_queue(Name=queue_name, Status="PAUSED", Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: mc.delete_queue(Name=queue_name), "NotFoundException"))
    job = _submit(mc, Role=role_arn, Queue=queue_name, Settings=_settings(bucket), Tags={"sim2real": CHECK})
    job_id = job["Id"]
    ctx.on_cleanup(lambda: _settle(mc, job_id))
    assert _status(mc, job_id) == "SUBMITTED", "a job on a PAUSED queue must stay SUBMITTED"
    return job_id


def _cancel_and_confirm(mc, job_id: str) -> None:
    """The legal call: cancelling the real id succeeds and the job reads back CANCELED."""
    mc.cancel_job(Id=job_id)
    deadline = time.monotonic() + 60
    status = _status(mc, job_id)
    while status != "CANCELED":
        if time.monotonic() > deadline:
            raise AssertionError(f"job read back {status!r} after CancelJob on its own id")
        time.sleep(2)
        status = _status(mc, job_id)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CancelJob with an id outside the '<13 digits>-<6 word chars>' format is refused with
    BadRequestException naming the format, and the live job it was cut from is left SUBMITTED.
    """
    mc = ctx.client("mediaconvert")
    job_id = _held_job(ctx, mc)
    assert re.fullmatch(r"\d{13}-\w{6}", job_id), f"job id {job_id!r} is not in the documented format"

    refused = (
        "BadRequestException",
        "You specified an invalid value for id. The resource ID must match the format '\\d{13}-\\w{6}'.",
    )
    truncated = job_id[:-1]
    got = _refusal(lambda: mc.cancel_job(Id=truncated))
    assert got == refused, f"CancelJob with a 5-character suffix answered {got!r}"
    lettered = "x" + job_id[1:]
    assert len(lettered) == len(job_id) and not re.fullmatch(r"\d{13}-\w{6}", lettered)
    got = _refusal(lambda: mc.cancel_job(Id=lettered))
    assert got == refused, f"CancelJob with a letter in the digit stamp answered {got!r}"
    status = _status(mc, job_id)
    assert status == "SUBMITTED", f"the refused cancels moved the real job to {status!r}"

    _cancel_and_confirm(mc, job_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
