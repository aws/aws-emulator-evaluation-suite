"""jobs-query-resubmitted-next-token-returns-same-page."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jobs-query-resubmitted-next-token-returns-same-page"
GROUP = "jobs-query"
SERVICES = ["mediaconvert"]

_LABEL = {"sim2real": CHECK}
_OPEN = ("SUBMITTED", "PROGRESSING")


def _undo(fn, *gone_codes: str):
    """Run ``fn`` as a cleanup; only the named not-found codes count as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _left(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 60.0))


def _render_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-mctok-").lower()
    request = {"Bucket": name}
    if ctx.region != "us-east-1":
        request["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**request)
    ctx.on_cleanup(_undo(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    return name


def _transcode_role(ctx, bucket: str) -> str:
    """A role MediaConvert may assume, writing only under the check's bucket."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-mctok-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "mediaconvert.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:PutObject"],
        "Resource": f"arn:aws:s3:::{bucket}/*",
    }]}
    iam.put_role_policy(RoleName=name, PolicyName="renders", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_undo(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="renders"), "NoSuchEntity"
    ))
    return arn


def _held_job(mc, role: str, queue: str, bucket: str) -> str:
    """Submit a generated-input job to the paused queue; retry only a not-yet-assumable role."""
    settings = {
        "Inputs": [{"VideoGenerator": {"Duration": 1000}}],
        "OutputGroups": [{
            "Name": "File Group",
            "OutputGroupSettings": {
                "Type": "FILE_GROUP_SETTINGS",
                "FileGroupSettings": {"Destination": f"s3://{bucket}/out/"},
            },
            "Outputs": [{
                "ContainerSettings": {"Container": "MP4"},
                "VideoDescription": {"CodecSettings": {
                    "Codec": "H_264",
                    "H264Settings": {"RateControlMode": "QVBR", "MaxBitrate": 1000000},
                }},
            }],
        }],
    }
    pause = 2.0
    for attempt in range(8):
        try:
            return mc.create_job(Role=role, Queue=queue, Settings=settings, Tags=_LABEL)["Job"]["Id"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ForbiddenException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    raise AssertionError("CreateJob never accepted the new role")


def _cancel_if_open(mc, job_id: str) -> None:
    if mc.get_job(Id=job_id)["Job"]["Status"] in _OPEN:
        mc.cancel_job(Id=job_id)


def _remove_queue(mc, name: str) -> None:
    """DeleteQueue once the canceled jobs release it; bounded, with backoff."""
    pause = 2.0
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
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)


def _results(mc, request: dict, budget_s: float) -> dict:
    """Start one jobs query and poll GetJobsQueryResults until it is COMPLETE."""
    query_id = mc.start_jobs_query(**request)["Id"]
    deadline = time.monotonic() + budget_s
    while True:
        got = mc.get_jobs_query_results(Id=query_id)
        if got["Status"] in ("COMPLETE", "ERROR"):
            break
        assert time.monotonic() < deadline, f"jobs query still {got['Status']!r} after {budget_s}s"
        time.sleep(1.5)
    assert got["Status"] == "COMPLETE", f"jobs query ended {got['Status']!r}"
    return got


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A NextToken from a completed jobs query can be submitted again: each resubmission returns
    the same next page, the queue job the first page did not hold, and no further token.
    """
    mc = ctx.client("mediaconvert")
    bucket = _render_bucket(ctx)
    role = _transcode_role(ctx, bucket)

    queue = ctx.unique_name("sim2real-mctok-")
    mc.create_queue(Name=queue, Status="PAUSED", Tags=_LABEL)
    ctx.on_cleanup(lambda: _remove_queue(mc, queue))

    jobs = set()
    for _ in range(2):
        job_id = _held_job(mc, role, queue, bucket)
        ctx.on_cleanup(lambda jid=job_id: _cancel_if_open(mc, jid))
        jobs.add(job_id)

    scope = {"FilterList": [{"Key": "queue", "Values": [queue]}], "MaxResults": 1}
    # A just-submitted job can take a moment to become visible to jobs queries.
    deadline = time.monotonic() + _left(ctx, 120.0)
    while True:
        first = _results(mc, scope, _left(ctx, 60.0))
        token = first.get("NextToken")
        if token or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    first_ids = [j["Id"] for j in first.get("Jobs", [])]
    assert token, f"a one-job page over a queue of 2 jobs carried no NextToken; page {first_ids!r}"
    assert len(first_ids) == 1 and set(first_ids) <= jobs, (
        f"first page held {len(first_ids)} job(s), {len(set(first_ids) & jobs)} of them queued here"
    )

    replays = [_results(mc, {**scope, "NextToken": token}, _left(ctx, 60.0)) for _ in range(2)]
    pages = [[j["Id"] for j in page.get("Jobs", [])] for page in replays]
    assert pages[0] == pages[1], f"the same NextToken answered two different pages: {pages!r}"
    assert len(pages[0]) == 1, f"MaxResults 1 page after the token held {len(pages[0])} jobs"
    assert set(first_ids) | set(pages[0]) == jobs and not set(first_ids) & set(pages[0]), (
        "the first page and the token's page do not partition the queue's 2 jobs: "
        f"{len(set(pages[0]) & set(first_ids))} job(s) repeated"
    )
    tails = [page.get("NextToken") for page in replays]
    assert tails == [None, None], f"the last page still carried a NextToken: {[bool(t) for t in tails]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
