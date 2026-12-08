"""get-metric-data-rejects-next-token-issued-for-another-request."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-metric-data-rejects-next-token-issued-for-another-request"
GROUP = "pagination"
SERVICES = ["cloudwatch"]

def _refusal(fn):
    """The (code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the NextToken to be refused, but the call succeeded: {answer!r}")


def _altered(token: str) -> str:
    """The token with its middle character replaced by a different one."""
    i = len(token) // 2
    swap = "Q" if token[i] != "Q" else "R"
    return token[:i] + swap + token[i + 1:]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A GetMetricData NextToken continues only the request that issued it: the same token with
    another query Id, another start time, or one altered character is refused InvalidNextToken.
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name()
    minute = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    written = {minute - timedelta(minutes=k): float(k * 7) for k in range(1, 6)}
    cw.put_metric_data(
        Namespace=namespace,
        MetricData=[
            {"MetricName": "Depth", "Timestamp": ts, "Value": v, "Unit": "Count"}
            for ts, v in written.items()
        ],
    )

    def query(qid):
        return {
            "Id": qid,
            "MetricStat": {
                "Metric": {"Namespace": namespace, "MetricName": "Depth"},
                "Period": 60,
                "Stat": "Maximum",
            },
        }

    start = minute - timedelta(minutes=6)
    end = minute + timedelta(minutes=1)

    def read(queries, start_time, **extra):
        return cw.get_metric_data(
            MetricDataQueries=queries, StartTime=start_time, EndTime=end, MaxDatapoints=2, **extra
        )

    deadline = time.monotonic() + 180
    while True:
        everything = cw.get_metric_data(MetricDataQueries=[query("m1")], StartTime=start, EndTime=end)
        if len(everything["MetricDataResults"][0]["Values"]) == len(written):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the written datapoints never became readable: {everything!r}")
        time.sleep(2)

    first = read([query("m1")], start)
    token = first.get("NextToken")
    assert isinstance(token, str) and token and token.strip() == token, (
        f"a 2-datapoint page of a {len(written)}-datapoint result returned no usable NextToken "
        f"(type {type(token).__name__})"
    )
    first_stamps = first["MetricDataResults"][0]["Timestamps"]

    # Positive control: the identical request with the issued token reads the next page.
    second = read([query("m1")], start, NextToken=token)
    second_pairs = list(zip(second["MetricDataResults"][0]["Timestamps"], second["MetricDataResults"][0]["Values"]))
    assert second_pairs, f"the issued token returned an empty next page: {second!r}"
    assert not set(first_stamps) & {ts for ts, _ in second_pairs}, (
        f"the next page repeated timestamps of the first: {first_stamps!r} vs {second_pairs!r}"
    )
    assert all(written.get(ts) == v for ts, v in second_pairs), (
        f"the next page returned datapoints that were never written: {second_pairs!r}"
    )

    refused = {
        "another query Id": _refusal(lambda: read([query("other")], start, NextToken=token)),
        "another start time": _refusal(
            lambda: read([query("m1")], start - timedelta(minutes=3), NextToken=token)
        ),
        "an altered token": _refusal(lambda: read([query("m1")], start, NextToken=_altered(token))),
    }
    for variant, got in refused.items():
        # The refusal body carries only the error type and no message member, so the message is empty.
        assert got == ("InvalidNextToken", ""), (
            f"the token replayed with {variant} answered {got!r}, expected ('InvalidNextToken', '')"
        )

    # The refusals consumed nothing: the issued token still continues its own request.
    again = read([query("m1")], start, NextToken=token)
    again_pairs = list(zip(again["MetricDataResults"][0]["Timestamps"], again["MetricDataResults"][0]["Values"]))
    assert again_pairs == second_pairs, (
        f"after the refusals the issued token read {again_pairs!r}, expected the same page {second_pairs!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
