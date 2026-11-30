"""jobs-query-next-token-pages-in-creation-order."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jobs-query-next-token-pages-in-creation-order"
GROUP = "query"
SERVICES = ["mediaconvert"]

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


def _transcode_role(ctx, bucket: str) -> str:
    """A role MediaConvert may assume, allowed to read and write only the check's own bucket."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-mcjp-role-")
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


def _page(mc, filters: list, order: str, size: int, token: str | None) -> dict:
    """One page of a jobs query, run to COMPLETE: its jobs and the token for the next page."""
    request = {"FilterList": filters, "MaxResults": size, "Order": order}
    if token:
        request["NextToken"] = token
    query_id = mc.start_jobs_query(**request)["Id"]
    deadline = time.monotonic() + 60.0
    while True:
        answer = mc.get_jobs_query_results(Id=query_id)
        if answer.get("Status") in ("COMPLETE", "ERROR"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"jobs query page still {answer.get('Status')!r} after 60 s")
        time.sleep(2.0)
    assert answer["Status"] == "COMPLETE", f"jobs query page ended {answer['Status']!r}"
    return answer


def _walk_one_job_pages(mc, filters: list, order: str, total: int) -> list:
    """Follow NextToken over one-job pages; every page but the last holds one job and a token."""
    ids: list = []
    token = None
    for page_no in range(total + 2):
        answer = _page(mc, filters, order, 1, token)
        ids.extend(j["Id"] for j in answer["Jobs"])
        token = answer.get("NextToken")
        if page_no == 0:
            assert token, f"the first {order} one-job page of a {total}-job queue had no NextToken"
        if not token:
            return ids
        assert len(answer["Jobs"]) == 1, (
            f"a {order} one-job page that returned a NextToken held {len(answer['Jobs'])} jobs"
        )
    raise AssertionError(f"{order} one-job pages still had a NextToken after {total + 2} pages")


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A jobs query capped at one job per page hands out a NextToken that walks every job of the
    queue exactly once, newest first whichever Order is requested, and its last page has no token.
    """
    mc = ctx.client("mediaconvert")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-mcjp-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    role_arn = _transcode_role(ctx, bucket)

    queue = ctx.unique_name("sim2real-mcjp-held-")
    mc.create_queue(Name=queue, Status="PAUSED", Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: mc.delete_queue(Name=queue), "NotFoundException"))
    submitted: list = []
    for _ in range(3):
        if submitted:
            # Space the submissions so no two jobs share a CreatedAt second.
            time.sleep(1.5)
        submitted.append(_submit_held_job(ctx, mc, role_arn, queue, bucket))

    by_queue = [{"Key": "queue", "Values": [queue]}]
    whole = _converged_ids(mc, by_queue, set(submitted))
    assert sorted(whole) == sorted(submitted), (
        f"the queue's query listed {whole!r}, expected its {len(submitted)} jobs"
    )

    newest_first = list(reversed(submitted))
    for order in ("ASCENDING", "DESCENDING"):
        walked = _walk_one_job_pages(mc, by_queue, order, len(submitted))
        assert walked == newest_first, (
            f"{order} one-job pages walked {walked!r}, expected {newest_first!r} newest first"
        )

    full = _page(mc, by_queue, "DESCENDING", 20, None)
    assert "NextToken" not in full, "a page with room for every job still returned a NextToken"
    full_ids = [j["Id"] for j in full["Jobs"]]
    assert full_ids == newest_first, (
        f"a twenty-job page listed {full_ids!r}, expected {newest_first!r} newest first"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
