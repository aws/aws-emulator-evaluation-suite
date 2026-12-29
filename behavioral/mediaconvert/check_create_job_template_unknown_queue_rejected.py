"""create-job-template-unknown-queue-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-job-template-unknown-queue-rejected"
GROUP = "job-templates"
SERVICES = ["mediaconvert"]

_LABEL = {"sim2real": CHECK}


def _outputs(bucket: str) -> dict:
    return {"OutputGroups": [{
        "Name": "File Group",
        "OutputGroupSettings": {
            "Type": "FILE_GROUP_SETTINGS",
            "FileGroupSettings": {"Destination": f"s3://{bucket}/renders/"},
        },
        "Outputs": [{
            "ContainerSettings": {"Container": "MP4"},
            "VideoDescription": {"CodecSettings": {
                "Codec": "H_264",
                "H264Settings": {"RateControlMode": "QVBR", "MaxBitrate": 1500000},
            }},
        }],
    }]}


def _undo(fn, *gone_codes: str):
    """Run ``fn`` as a cleanup; only the named not-found codes count as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refused(fn) -> tuple:
    """The (code, message) a call is refused with; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer.get('JobTemplate')!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateJobTemplate naming a queue that does not exist is refused with NotFoundException
    and leaves no template, while the same request naming the check's own queue is accepted.
    """
    mc = ctx.client("mediaconvert")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mcjt-out-").lower()
    placement = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**placement)
    ctx.on_cleanup(_undo(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    settings = _outputs(bucket)
    queue = ctx.unique_name("sim2real-mcjt-q-")
    mc.create_queue(Name=queue, Status="PAUSED", Tags=_LABEL)
    ctx.on_cleanup(_undo(lambda: mc.delete_queue(Name=queue), "NotFoundException"))
    missing = ctx.unique_name("sim2real-mcjt-none-")
    gone = _refused(lambda: mc.get_queue(Name=missing))
    assert gone == ("NotFoundException", "The resource you specified in name was not found."), (
        f"GetQueue on a queue never created answered {gone!r}"
    )

    refused_name = ctx.unique_name("sim2real-mcjt-bad-")
    # Registered first so an unexpected acceptance still leaves nothing behind.
    ctx.on_cleanup(_undo(lambda: mc.delete_job_template(Name=refused_name), "NotFoundException"))
    got = _refused(lambda: mc.create_job_template(
        Name=refused_name, Queue=missing, Settings=settings, Tags=_LABEL
    ))
    assert got == ("NotFoundException", "The resource you specified in queue was not found."), (
        f"CreateJobTemplate naming a missing queue answered {got!r}"
    )
    absent = _refused(lambda: mc.get_job_template(Name=refused_name))
    assert absent == ("NotFoundException", "The resource you specified in name was not found."), (
        f"GetJobTemplate after the refused create answered {absent!r}"
    )

    accepted_name = ctx.unique_name("sim2real-mcjt-ok-")
    made = mc.create_job_template(
        Name=accepted_name, Queue=queue, Settings=settings, Tags=_LABEL
    )["JobTemplate"]
    ctx.on_cleanup(_undo(lambda: mc.delete_job_template(Name=accepted_name), "NotFoundException"))
    read = mc.get_job_template(Name=accepted_name)["JobTemplate"]
    assert read["Name"] == accepted_name, f"GetJobTemplate returned name {read['Name']!r}"
    assert read["Queue"] == made["Queue"] and read["Queue"].endswith(f":queues/{queue}"), (
        f"the accepted template's queue reads {read['Queue']!r}"
    )
    assert read["Type"] == "CUSTOM", f"the accepted template's type is {read['Type']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
