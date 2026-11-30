"""bucket-metric-data-unknown-bucket-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-metric-data-unknown-bucket-rejected"
GROUP = "bucket-metrics"
SERVICES = ["lightsail"]

# A closed three-day window in early 2026: no bucket created now has datapoints inside it.
_WINDOW_START = 1767225600
_WINDOW_END = _WINDOW_START + 3 * 86400
_BUSY = "A conflicting conditional operation is currently in progress against this resource. Please try again later."


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _metrics(ls, bucket: str, metric: str, unit: str, statistic: str):
    return ls.get_bucket_metric_data(
        bucketName=bucket, metricName=metric, startTime=_WINDOW_START, endTime=_WINDOW_END,
        period=86400, statistics=[statistic], unit=unit,
    )


def _delete_bucket(ls, bucket: str) -> None:
    """Force-delete ``bucket``, waiting out the refusal Lightsail sends while its setup settles."""
    delay = 2.0
    for attempt in range(10):
        try:
            ls.delete_bucket(bucketName=bucket, forceDelete=True)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "NotFoundException":
                return
            if err["Code"] != "InvalidInputException" or err["Message"] != _BUSY or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _wait_bucket_ready(ls, bucket: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        state = ls.get_buckets(bucketName=bucket)["buckets"][0]["state"]["code"]
        if state == "OK":
            return
        assert time.monotonic() < deadline, f"bucket state stayed {state!r} for {budget_s}s"
        time.sleep(2)


def _wait_bucket_gone(ls, bucket: str, budget_s: float) -> str:
    """The NotFoundException message a metric read of ``bucket`` gets once it is gone."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            _metrics(ls, bucket, "BucketSizeBytes", "Bytes", "Average")
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "NotFoundException":
                return err["Message"]
            raise
        assert time.monotonic() < deadline, f"metrics for deleted {bucket!r} still served after {budget_s}s"
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Bucket metric reads resolve only buckets the account holds: an owned bucket answers with its
    metric name, an unknown or deleted one is NotFoundException naming it, and only Average is accepted.
    """
    ls = ctx.client("lightsail")
    bucket = ctx.unique_name("sim2real-behav-lsbm-")
    unknown = ctx.unique_name("sim2real-behav-lsbm-none-")

    ls.create_bucket(
        bucketName=bucket, bundleId="small_1_0", tags=[{"key": "sim2real", "value": CHECK}]
    )
    ctx.on_cleanup(lambda b=bucket: _delete_bucket(ls, b))
    _wait_bucket_ready(ls, bucket, min(180.0, ctx.time_left() / 3))

    size = _metrics(ls, bucket, "BucketSizeBytes", "Bytes", "Average")
    assert size.get("metricName") == "BucketSizeBytes", f"size read named {size.get('metricName')!r}"
    assert size.get("metricData") == [], f"a window before the bucket existed held {size.get('metricData')!r}"
    count = _metrics(ls, bucket, "NumberOfObjects", "Count", "Average")
    assert count.get("metricName") == "NumberOfObjects", f"count read named {count.get('metricName')!r}"
    assert count.get("metricData") == [], f"a window before the bucket existed held {count.get('metricData')!r}"

    code, msg = _refusal(lambda: _metrics(ls, unknown, "BucketSizeBytes", "Bytes", "Average"))
    assert code == "NotFoundException", f"unknown bucket gave {code!r}: {msg!r}"
    assert msg == f"Requested resource not found: {{{unknown}}}", f"unknown bucket message was {msg!r}"

    code, msg = _refusal(lambda: _metrics(ls, bucket, "BucketSizeBytes", "Bytes", "Maximum"))
    assert code == "InvalidInputException", f"Maximum statistic gave {code!r}: {msg!r}"
    assert msg == "Invalid statistics. Statistics can only be [Average].", f"Maximum statistic message was {msg!r}"

    _delete_bucket(ls, bucket)
    msg = _wait_bucket_gone(ls, bucket, min(180.0, ctx.time_left() / 2))
    assert msg == f"Requested resource not found: {{{bucket}}}", f"deleted bucket message was {msg!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
