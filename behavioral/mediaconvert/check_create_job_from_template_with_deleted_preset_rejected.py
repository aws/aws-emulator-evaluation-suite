"""create-job-from-template-with-deleted-preset-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-job-from-template-with-deleted-preset-rejected"
GROUP = "templates"
SERVICES = ["mediaconvert"]

_TAG = {"sim2real": "template-preset-gone"}

_PRESET = {
    "ContainerSettings": {"Container": "MP4"},
    "VideoDescription": {
        "Width": 640,
        "Height": 360,
        "CodecSettings": {
            "Codec": "H_264",
            "H264Settings": {
                "RateControlMode": "QVBR",
                "QvbrSettings": {"QvbrQualityLevel": 5},
                "MaxBitrate": 1500000,
            },
        },
    },
}


def _gone(undo, *not_found: str):
    """A cleanup that runs ``undo`` and returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


def _bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-mctp-")
    kwargs = {"Bucket": name}
    # us-east-1 is S3's default Region and takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_gone(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in _TAG.items()]}
    )
    return name


def _role(ctx, bucket: str) -> str:
    """A role MediaConvert assumes, scoped to object reads and writes in the check's bucket."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-mctp-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "mediaconvert.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject"],
            "Resource": f"arn:aws:s3:::{bucket}/*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="objects", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="objects"), "NoSuchEntity"
    ))
    return arn


def _template_settings(preset: str, bucket: str) -> dict:
    return {
        "OutputGroups": [{
            "Name": "File Group",
            "OutputGroupSettings": {
                "Type": "FILE_GROUP_SETTINGS",
                "FileGroupSettings": {"Destination": f"s3://{bucket}/rendered/"},
            },
            "Outputs": [{"Preset": preset, "NameModifier": "-small"}],
        }],
    }


def _job_from_template(mc, role: str, template: str, queue: str, bucket: str):
    return mc.create_job(
        Role=role,
        JobTemplate=template,
        Queue=queue,
        Settings={"Inputs": [{"FileInput": f"s3://{bucket}/clip.mp4"}]},
        Tags=_TAG,
    )


def _first_job(mc, role: str, template: str, queue: str, bucket: str) -> str:
    """CreateJob from the template, retrying only the ForbiddenException of a new role."""
    delay = 2.0
    for attempt in range(8):
        try:
            return _job_from_template(mc, role, template, queue, bucket)["Job"]["Id"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ForbiddenException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    raise AssertionError("CreateJob never accepted the new role")


def _cancel_if_open(mc, job_id: str) -> None:
    if mc.get_job(Id=job_id)["Job"]["Status"] in ("SUBMITTED", "PROGRESSING"):
        mc.cancel_job(Id=job_id)


def _delete_queue(mc, name: str) -> None:
    """Delete the queue once its canceled jobs release it; bounded, with backoff."""
    delay = 2.0
    for attempt in range(10):
        try:
            mc.delete_queue(Name=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)


def _queue_job_ids(mc, queue: str, expect: str, budget_s: float) -> set:
    """Every job ListJobs shows in the queue, polled until the job ``expect`` is listed."""
    deadline = time.monotonic() + budget_s
    while True:
        ids: set = set()
        for page in mc.get_paginator("list_jobs").paginate(Queue=queue):
            ids.update(j["Id"] for j in page["Jobs"])
        if expect in ids or time.monotonic() > deadline:
            return ids
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateJob from a job template whose output preset was deleted is refused and submits no job;
    recreating the preset under the same name lets the identical CreateJob succeed again.
    """
    mc = ctx.client("mediaconvert")
    bucket = _bucket(ctx)
    role = _role(ctx, bucket)

    queue = ctx.unique_name("sim2real-mctp-")
    mc.create_queue(Name=queue, Status="PAUSED", Tags=_TAG)
    ctx.on_cleanup(lambda: _delete_queue(mc, queue))

    preset = ctx.unique_name("sim2real-mctp-")
    mc.create_preset(Name=preset, Settings=_PRESET, Tags=_TAG)
    ctx.on_cleanup(_gone(lambda: mc.delete_preset(Name=preset), "NotFoundException"))

    template = ctx.unique_name("sim2real-mctp-")
    mc.create_job_template(
        Name=template, Queue=queue, Settings=_template_settings(preset, bucket), Tags=_TAG
    )
    ctx.on_cleanup(_gone(lambda: mc.delete_job_template(Name=template), "NotFoundException"))

    control = _first_job(mc, role, template, queue, bucket)
    ctx.on_cleanup(lambda jid=control: _cancel_if_open(mc, jid))

    mc.delete_preset(Name=preset)
    code, message = _refusal(lambda: _job_from_template(mc, role, template, queue, bucket))
    missing = "The resource you specified in settings.outputGroups[0].outputs[0].preset was not found."
    assert (code, message) == ("NotFoundException", missing), (
        f"CreateJob from a template naming a deleted preset answered {(code, message)!r}"
    )
    listed = _queue_job_ids(mc, queue, control, 90.0)
    assert listed == {control}, (
        f"the refused CreateJob left {len(listed)} job(s) in the queue; expected only the control"
    )

    mc.create_preset(Name=preset, Settings=_PRESET, Tags=_TAG)
    again = _job_from_template(mc, role, template, queue, bucket)["Job"]
    ctx.on_cleanup(lambda jid=again["Id"]: _cancel_if_open(mc, jid))
    assert again["Status"] == "SUBMITTED", f"restored CreateJob answered status {again['Status']!r}"
    out = again["Settings"]["OutputGroups"][0]["Outputs"][0]
    assert out["VideoDescription"]["Width"] == 640, (
        f"job from the template did not take the recreated preset's width: {out.get('VideoDescription')!r}"
    )
    mc.cancel_job(Id=control)
    mc.cancel_job(Id=again["Id"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
