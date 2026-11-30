"""put-metric-data-body-over-five-mebibytes-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-metric-data-body-over-five-mebibytes-rejected"
GROUP = "metric-data-limits"
SERVICES = ["cloudwatch"]

# The largest uncompressed PutMetricData body CloudWatch accepts, in bytes.
_BODY_LIMIT = 5 * 1024 * 1024
_ENTRIES = 190
_DIMS = 30
_START_LEN = 800
_MAX_VALUE_LEN = 1024


def _refusal(fn):
    """The HTTP status and Error of the refusal ``fn`` raises; success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], exc.response["Error"]
    raise AssertionError(f"PutMetricData was expected to be refused but returned {result!r}")


def _entries(name, lengths, ts):
    """One datum per row of ``lengths``, dimension j of a row padded to lengths[row][j] chars."""
    return [
        {
            "MetricName": name,
            "Dimensions": [
                {"Name": f"Pad{j:02d}", "Value": chr(97 + j % 26) * n} for j, n in enumerate(row)
            ],
            "Timestamp": ts,
            "Value": 1.0,
        }
        for row in lengths
    ]


def _grow(lengths, extra):
    """``lengths`` with ``extra`` characters added, filling values from the last row backwards."""
    grown = [list(row) for row in lengths]
    for row in reversed(grown):
        for j in range(len(row)):
            take = min(extra, _MAX_VALUE_LEN - row[j])
            row[j] += take
            extra -= take
    assert extra == 0, f"{extra!r} bytes of padding left over after filling every value"
    return grown


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An uncompressed PutMetricData body of exactly 5 MiB is ingested; one byte more is refused
    with 413 RequestEntityTooLarge naming the size, and none of that request's data is stored.
    """
    # Nothing to tear down: CloudWatch has no call that deletes metric data, and the namespace
    # is unique to this run.
    cw = ctx.client("cloudwatch", config=Config(disable_request_compression=True))
    sizes: list[int] = []

    def _record_size(request, **_):
        sizes.append(len(request.body or b""))

    cw.meta.events.register("before-send.cloudwatch.PutMetricData", _record_size)

    namespace = ctx.unique_name("sim2real-pmd-body")
    ts = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    base = [[_START_LEN] * _DIMS for _ in range(_ENTRIES)]

    # A first accepted body, far above 1 MB, measures what the encoding adds per character.
    cw.put_metric_data(Namespace=namespace, MetricData=_entries("Base", base, ts))
    base_size = sizes[-1]
    assert 1_000_000 < base_size < _BODY_LIMIT, (
        f"the measuring body was {base_size!r} bytes, expected between 1000000 and {_BODY_LIMIT}"
    )

    edge = _grow(base, _BODY_LIMIT - base_size)
    over = _grow(edge, 1)

    status, error = _refusal(
        lambda: cw.put_metric_data(Namespace=namespace, MetricData=_entries("Over", over, ts))
    )
    over_size = sizes[-1]
    assert over_size == _BODY_LIMIT + 1, f"the over-limit body was {over_size!r} bytes"
    code = error.get("Code")
    assert (status, code) == (413, "RequestEntityTooLarge"), (
        f"the {over_size}-byte body was refused with {(status, code)!r}, "
        "expected (413, 'RequestEntityTooLarge')"
    )
    # The message names the measured request size between a fixed head and the limit.
    message = error.get("Message", "")
    assert message.startswith("Request size ") and message.endswith(
        f" exceeded {_BODY_LIMIT} bytes"
    ), f"the refusal message {message!r} is not 'Request size <n> exceeded {_BODY_LIMIT} bytes'"
    named = message.removeprefix("Request size ").split(" ", 1)[0]
    assert named == str(over_size), (
        f"the refusal named a {named!r}-byte request, expected the measured {over_size}"
    )

    cw.put_metric_data(Namespace=namespace, MetricData=_entries("Edge", edge, ts))
    edge_size = sizes[-1]
    assert edge_size == _BODY_LIMIT, f"the at-limit body was {edge_size!r} bytes, not {_BODY_LIMIT}"

    def _stats(name, row):
        dims = _entries(name, [row], ts)[0]["Dimensions"]
        return cw.get_metric_statistics(
            Namespace=namespace,
            MetricName=name,
            Dimensions=dims,
            StartTime=ts,
            EndTime=ts + timedelta(seconds=60),
            Period=60,
            Statistics=["SampleCount", "Sum"],
        )["Datapoints"]

    # Rows with identical padding share one series, so each series' SampleCount counts its rows.
    def _series(rows, row):
        return float(sum(1 for r in rows if r == row))

    def _assert_stored(points, row, what):
        want = _series(edge, row)
        assert len(points) == 1, f"the {what} series read back {points!r}, expected one datapoint"
        got = (points[0]["SampleCount"], points[0]["Sum"])
        assert got == (want, want), (
            f"the {what} series holds (SampleCount, Sum) {got!r}, expected {(want, want)!r}"
        )

    unpadded, padded = edge[0], edge[-1]
    assert unpadded != padded, "the at-limit body's first and last rows carry the same padding"
    deadline, pause = time.monotonic() + 180, 1.0
    for _ in range(20):
        first, last = _stats("Edge", unpadded), _stats("Edge", padded)
        if (first and last) or time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    _assert_stored(first, unpadded, "at-limit unpadded")
    _assert_stored(last, padded, "at-limit padded")

    # Both at-limit series, sent after the refusal, are visible: the refused data would be by now.
    for row, what in ((over[0], "unpadded"), (over[-1], "padded")):
        refused = _stats("Over", row)
        assert refused == [], f"the refused {over_size}-byte body left {what} points {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
