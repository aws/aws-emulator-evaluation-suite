"""create-bucket-name-of-sixty-four-characters-rejected-at-sixty-three-accepted."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-bucket-name-of-sixty-four-characters-rejected-at-sixty-three-accepted"
GROUP = "bucket-name-length"
SERVICES = ["s3"]

_LIMIT = 63


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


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


def _refusal(fn):
    """(code, message, BucketName, HTTP status) of the refusal ``fn`` raises; success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return err.get("Code"), err.get("Message"), err.get("BucketName"), status
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _create_params(ctx, name):
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    return params


def _listed(ctx, s3, prefix, expected):
    """Bucket names under ``prefix``, polled until ``expected`` is listed or the budget runs out."""
    deadline = time.monotonic() + max(20.0, min(90.0, _time_left(ctx) / 4))
    while True:
        pages = s3.get_paginator("list_buckets").paginate(Prefix=prefix, BucketRegion=ctx.region)
        names = sorted(b["Name"] for page in pages for b in page.get("Buckets", []))
        if expected in names or time.monotonic() > deadline:
            return names
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A general purpose bucket name of exactly 63 characters is created, and the same name with
    one more character is refused with InvalidBucketName and creates nothing.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html
    """
    s3 = ctx.client("s3")
    stem = ctx.unique_name("sim2real-len-")
    at_limit = (stem + "-" + "q" * _LIMIT)[:_LIMIT]
    over_limit = at_limit + "q"
    assert (len(at_limit), len(over_limit)) == (_LIMIT, _LIMIT + 1), (
        f"name lengths were {(len(at_limit), len(over_limit))!r}"
    )

    s3.create_bucket(**_create_params(ctx, at_limit))
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=at_limit), "NoSuchBucket"))
    s3.put_object(Bucket=at_limit, Key="probe.txt", Body=b"at the limit")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=at_limit, Key="probe.txt"), "NoSuchBucket"))
    body = s3.get_object(Bucket=at_limit, Key="probe.txt")["Body"].read()
    assert body == b"at the limit", f"the 63-character bucket served {body!r}"

    got = _refusal(lambda: s3.create_bucket(**_create_params(ctx, over_limit)))
    assert got == ("InvalidBucketName", "The specified bucket is not valid.", over_limit, 400), (
        f"CreateBucket with a 64-character name answered {got[0]!r}, {got[1]!r}, status {got[3]!r}, "
        f"echoing a {len(got[2] or '')}-character name"
    )

    names = _listed(ctx, s3, stem, at_limit)
    assert names == [at_limit], (
        f"ListBuckets under the run's prefix holds {len(names)} bucket(s) of lengths "
        f"{[len(n) for n in names]!r}, expected only the 63-character one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
