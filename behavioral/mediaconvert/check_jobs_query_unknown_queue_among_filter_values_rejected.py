"""jobs-query-unknown-queue-among-filter-values-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jobs-query-unknown-queue-among-filter-values-rejected"
GROUP = "query"
SERVICES = ["mediaconvert"]

_MISSING_QUEUE = ("NotFoundException", "The resource you specified in queue was not found.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected StartJobsQuery to be refused, it answered {answer!r}")


def _transcode_role(ctx, bucket: str) -> str:
    """A role MediaConvert may assume, allowed to read and write only the check's own bucket."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-mcjq-role-")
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
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
            }
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="media-io", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="media-io"), "NoSuchEntity")
    )
    return arn


def _settings(bucket: str) -> dict:
    return {
        "Inputs": [{"FileInput": f"s3://{bucket}/source/clip.mp4"}],
        "OutputGroups": [
            {
                "Name": "File Group",
                "OutputGroupSettings": {
                    "Type": "FILE_GROUP_SETTINGS",
                    "FileGroupSettings": {"Destination": f"s3://{bucket}/rendition/"},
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


def _cancel_and_settle(mc, job_id: str) -> None:
    """Cancel a held job unless it already is, and wait until it is CANCELED."""
    if mc.get_job(Id=job_id)["Job"]["Status"] != "CANCELED":
        mc.cancel_job(Id=job_id)
    deadline = time.monotonic() + 60.0
    while True:
        status = mc.get_job(Id=job_id)["Job"]["Status"]
        if status == "CANCELED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {status!r} 60 s after CancelJob")
        time.sleep(2.0)


def _submit_held_job(ctx, mc, role_arn: str, queue: str, bucket: str) -> str:
    """Submit a job to a paused queue; the first use of a new role is retried while IAM settles."""
    for attempt in range(10):
        try:
            job = mc.create_job(
                Role=role_arn, Queue=queue, Settings=_settings(bucket), Tags={"sim2real": CHECK}
            )["Job"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ForbiddenException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 1.5**attempt, 10.0))
    ctx.on_cleanup(lambda jid=job["Id"]: _cancel_and_settle(mc, jid))
    return job["Id"]


def _query_ids(mc, filters: list) -> list:
    """Run one jobs query to its terminal status and return the ids it lists, in answer order."""
    query_id = mc.start_jobs_query(FilterList=filters, MaxResults=20)["Id"]
    deadline = time.monotonic() + 60.0
    while True:
        answer = mc.get_jobs_query_results(Id=query_id)
        if answer.get("Status") in ("COMPLETE", "ERROR"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"jobs query still {answer.get('Status')!r} after 60 s")
        time.sleep(2.0)
    assert answer["Status"] == "COMPLETE", f"jobs query ended {answer['Status']!r}, not COMPLETE"
    flagged = [j["Id"] for j in answer["Jobs"] if "ErrorCode" in j or "ErrorMessage" in j]
    assert flagged == [], f"a held job carried an error in the query answer: {flagged!r}"
    return [j["Id"] for j in answer["Jobs"]]


def _converged_ids(mc, filters: list, want: set) -> list:
    """Re-run the query until it lists ``want``: new jobs reach the query index after a delay."""
    for attempt in range(12):
        ids = _query_ids(mc, filters)
        if set(ids) == want:
            break
        time.sleep(min(2.0 * 1.4**attempt, 10.0))
    return ids


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A jobs query whose queue filter names one unknown queue beside a real one is refused whole,
    rather than answering the real queue's jobs; once that queue exists the same query succeeds.
    """
    mc = ctx.client("mediaconvert")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-mcjq-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    role_arn = _transcode_role(ctx, bucket)

    held = ctx.unique_name("sim2real-mcjq-held-")
    mc.create_queue(Name=held, Status="PAUSED", Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: mc.delete_queue(Name=held), "NotFoundException"))
    job_id = _submit_held_job(ctx, mc, role_arn, held, bucket)

    # The positive control: the real queue alone is answered with its one job.
    alone = _converged_ids(mc, [{"Key": "queue", "Values": [held]}], {job_id})
    assert alone == [job_id], f"a query for the held queue listed {alone!r}, expected only its job"

    absent = ctx.unique_name("sim2real-mcjq-later-")
    both = [{"Key": "queue", "Values": [held, absent]}]
    got = _refusal(lambda: mc.start_jobs_query(FilterList=both, MaxResults=20))
    assert got == _MISSING_QUEUE, f"a query naming a queue that does not exist answered {got!r}"

    # The unknown name really is unknown: an independent read of it is refused too.
    try:
        found = mc.get_queue(Name=absent)["Queue"]["Name"]
    except ClientError as exc:
        found = exc.response["Error"]["Code"]
    assert found == "NotFoundException", f"GetQueue on the unknown queue answered {found!r}"

    mc.create_queue(Name=absent, Status="PAUSED", Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: mc.delete_queue(Name=absent), "NotFoundException"))

    restored = _converged_ids(mc, both, {job_id})
    assert restored == [job_id], (
        f"once both queues exist the identical query listed {restored!r}, expected only the held job"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
