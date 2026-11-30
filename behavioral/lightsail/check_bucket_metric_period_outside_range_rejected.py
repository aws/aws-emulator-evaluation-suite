"""bucket-metric-period-outside-range-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-metric-period-outside-range-rejected"
GROUP = "metrics"
SERVICES = ["lightsail"]

_DAY = 86400


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call answered {result!r}")


def _wait_bucket_ok(ls, name: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        state = ls.get_buckets(bucketName=name)["buckets"][0]["state"]["code"]
        if state == "OK":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"bucket {name} still in state {state!r} after {budget_s}s")
        time.sleep(2)


def _delete_bucket(ls, name: str) -> None:
    """DeleteBucket, waiting out the conflict a freshly created bucket answers for a while."""
    delay = 2.0
    for attempt in range(10):
        try:
            ls.delete_bucket(bucketName=name, forceDelete=True)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            busy = "conflicting conditional operation" in err.get("Message", "")
            if err["Code"] != "InvalidInputException" or not busy or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _teardown_bucket(ls, name: str):
    def run_undo() -> None:
        try:
            ls.get_buckets(bucketName=name)
            _delete_bucket(ls, name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return run_undo


@tags("axis:rejection", "cap:c2", "concern:metrics", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bucket metric read accepts a period of exactly 60 s and of one day, refuses 59 s and one
    day plus a second with InvalidInputException, and is refused with NotFoundException once the
    bucket is deleted.
    """
    # The service, not the SDK, must be the one that refuses an out-of-range period.
    ls = ctx.client("lightsail", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-lsbm-")[:54].rstrip("-")

    ls.create_bucket(bucketName=name, bundleId="small_1_0",
                     tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown_bucket(ls, name))
    _wait_bucket_ok(ls, name, min(300.0, ctx.time_left() / 3))

    end = int(time.time()) // 3600 * 3600
    start = end - _DAY  # one day at 60 s is the 1440-datapoint ceiling

    def read(period: int):
        return ls.get_bucket_metric_data(
            bucketName=name, metricName="NumberOfObjects", startTime=start, endTime=end,
            period=period, unit="Count", statistics=["Average"],
        )

    for period in (60, _DAY):
        got = read(period)
        assert got.get("metricName") == "NumberOfObjects", (
            f"period {period}: metricName was {got.get('metricName')!r}"
        )
        assert isinstance(got.get("metricData"), list), (
            f"period {period}: metricData was {got.get('metricData')!r}, expected a list"
        )

    for period in (59, _DAY + 1):
        got = _refusal(lambda p=period: read(p))
        assert got == ("InvalidInputException", "Invalid period, must be between 60 and 86400."), (
            f"period {period}: refusal was {got!r}"
        )

    _delete_bucket(ls, name)

    gone = _refusal(lambda: ls.get_buckets(bucketName=name))
    assert gone == ("NotFoundException", f"Requested resource not found: {{{name}}}"), (
        f"GetBuckets after delete answered {gone!r}"
    )

    got = _refusal(lambda: read(_DAY))
    assert got == ("NotFoundException", f"Requested resource not found: {{{name}}}"), (
        f"metric read of the deleted bucket answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
