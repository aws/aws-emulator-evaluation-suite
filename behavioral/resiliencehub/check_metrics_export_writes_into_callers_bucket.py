"""metrics-export-writes-into-callers-bucket."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metrics-export-writes-into-callers-bucket"
GROUP = "metrics-export"
SERVICES = ["resiliencehub"]

_TERMINAL = ("Success", "Failed")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_bucket(s3, name: str) -> None:
    """Empty and delete one bucket; only its own not-found code means it is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=name, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to the time left less ``reserve_s`` but not below half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _settle(rh, export_id: str, budget_s: float, cap_s: float | None = None) -> dict:
    """Read the export until it reaches a terminal status; raise if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        got = rh.describe_metrics_export(metricsExportId=export_id)
        if got["status"] in _TERMINAL:
            return got
        if time.monotonic() > deadline:
            if cap_s is not None and budget_s < cap_s:
                raise TimeoutError(
                    f"export still {got['status']!r}: the run budget ended first; not graded"
                )
            raise AssertionError(f"export still {got['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _objects_under(s3, bucket: str, prefix: str, budget_s: float, cap_s: float) -> dict[str, int]:
    """Key -> size under ``prefix``, read until at least one key is listed or the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        found = {
            o["Key"]: o["Size"]
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
            for o in page.get("Contents", [])
        }
        if found or time.monotonic() > deadline:
            if not found and budget_s < cap_s:
                raise TimeoutError(
                    f"nothing under prefix {prefix!r} in the export's bucket: the run budget ended "
                    "first; not graded"
                )
            return found
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A metrics export ends Success with its location in the caller's bucket, the objects are there
    to read, the same client token returns the same export, and an unknown export id is not found.
    """
    rh = ctx.client("resiliencehub")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-rhx-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region where S3 takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    token = ctx.unique_name("sim2real-tok-")

    started = rh.start_metrics_export(bucketName=bucket, clientToken=token)
    export_id = started["metricsExportId"]
    assert re.fullmatch(_UUID, export_id), (
        f"the export id is not a lower-case UUID ({len(export_id)} characters)"
    )
    ctx.on_cleanup(lambda e=export_id: _settle(rh, e, min(300.0, ctx.time_left())))
    assert started["status"] in ("Pending", "InProgress", "Success"), (
        f"a new export started as {started['status']!r}"
    )

    done = _settle(rh, export_id, _budget_s(ctx, 600.0, 60), 600.0)
    assert done["status"] == "Success", f"export ended {done['status']!r}: {done!r}"
    assert "errorMessage" not in done, f"a successful export reports an error: {done!r}"
    location = done.get("exportLocation", {})
    assert location.get("bucket") == bucket, f"export location {location!r} is not the bucket asked for"
    prefix = location.get("prefix")
    assert prefix, f"export location {location!r} names no prefix inside the bucket"
    found = _objects_under(s3, bucket, prefix, _budget_s(ctx, 120.0, 60), 120.0)
    assert found, f"nothing under prefix {prefix!r} in the export's bucket"
    assert all(size > 0 for size in found.values()), f"an exported object is empty: {found!r}"

    replay = rh.start_metrics_export(bucketName=bucket, clientToken=token)
    assert replay["metricsExportId"] == export_id, (
        "the same token and bucket started a second export instead of returning the first"
    )
    again = rh.describe_metrics_export(metricsExportId=replay["metricsExportId"])
    assert again.get("exportLocation") == location, (
        f"the export returned for the reused token reports location {again.get('exportLocation')!r}, "
        f"not the original {location!r}"
    )

    absent = f"{export_id}x"
    code, message = _refusal(lambda: rh.describe_metrics_export(metricsExportId=absent))
    assert code == "ResourceNotFoundException", (
        f"reading an export id that was never issued was refused with {code!r}: {message!r}"
    )
    assert message.startswith("Invalid metricsExportId ") and message.endswith(absent), (
        f"the refusal for an export id that was never issued does not name that id: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
