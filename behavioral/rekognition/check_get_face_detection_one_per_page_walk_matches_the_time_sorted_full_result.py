"""get-face-detection-one-per-page-walk-matches-the-time-sorted-full-result."""
from __future__ import annotations

import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-face-detection-one-per-page-walk-matches-the-time-sorted-full-result"
GROUP = "pagination"
SERVICES = ["rekognition"]

# A few seconds of one person's face, shipped beside the check so a run fetches no media.
_CLIP = Path(__file__).parent / "deployments" / "face.mp4"
_OBJECT = "input/face-clip.mp4"
# A 3 s clip yields a few dozen detections at most; a walk that outruns this never ends.
_PAGE_CAP = 100


def _finished(rek, job_id: str, budget_s: float) -> dict:
    """The face detection job's first answer once its status is no longer IN_PROGRESS."""
    stop = time.monotonic() + budget_s
    while True:
        answer = rek.get_face_detection(JobId=job_id)
        if answer["JobStatus"] != "IN_PROGRESS":
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"face detection job unfinished after {budget_s:.0f}s")
        time.sleep(2)


def _bucket_teardown(ctx, s3, rek, bucket: str, job_ids: list[str]):
    """Delete the clip and its bucket after each detection job reading it has ended."""

    def undo() -> None:
        for job_id in job_ids:
            _finished(rek, job_id, max(10.0, (ctx.time_left() or 120.0) - 15.0))
        try:
            for item in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    return undo


def _detection_key(entry: dict) -> tuple:
    box = entry["Face"]["BoundingBox"]
    return (entry["Timestamp"], round(box["Left"], 4), round(box["Top"], 4))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetFaceDetection lists a stored video's faces sorted by time, and walking it one result per page
    through each NextToken yields exactly the full result: nothing repeated, nothing lost.

    Reference: https://docs.aws.amazon.com/rekognition/latest/APIReference/API_GetFaceDetection.html
    """
    rek = ctx.client("rekognition")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rek-faceclip-").lower()
    params = {"Bucket": bucket}
    # us-east-1 is S3's default Region and refuses an explicit LocationConstraint naming it.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    job_ids: list[str] = []
    ctx.on_cleanup(_bucket_teardown(ctx, s3, rek, bucket, job_ids))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_OBJECT, Body=_CLIP.read_bytes())

    job_id = rek.start_face_detection(Video={"S3Object": {"Bucket": bucket, "Name": _OBJECT}})["JobId"]
    job_ids.append(job_id)
    full = _finished(rek, job_id, min(600.0, (ctx.time_left() or 600.0) - 90.0))
    assert full["JobStatus"] == "SUCCEEDED", (
        f"face detection ended {full['JobStatus']!r}: {full.get('StatusMessage')!r}"
    )
    assert "NextToken" not in full, "the default 1000-result page of a short clip carried a NextToken"
    whole = [_detection_key(e) for e in full["Faces"]]
    assert len(whole) >= 2, f"a clip of a face yielded {len(whole)} detection(s), expected several"
    stamps = [k[0] for k in whole]
    assert stamps == sorted(stamps), f"detections were not sorted by Timestamp: {stamps!r}"

    walked: list[tuple] = []
    token = None
    for _ in range(_PAGE_CAP):
        kwargs = {"JobId": job_id, "MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = rek.get_face_detection(**kwargs)
        assert len(page["Faces"]) <= 1, f"a MaxResults=1 page held {len(page['Faces'])} faces"
        walked.extend(_detection_key(e) for e in page["Faces"])
        token = page.get("NextToken")
        if not token:
            break
    assert not token, f"still issuing a NextToken after {len(walked)} one-result pages"
    assert walked == whole, (
        f"one-per-page walk gave {len(walked)} detection(s) ({len(set(walked))} distinct) at "
        f"{[k[0] for k in walked]!r}; the full page gave {len(whole)} at {stamps!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
