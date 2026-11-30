"""mstrx-out-of-range-and-misspelt-percentiles-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mstrx-out-of-range-and-misspelt-percentiles-rejected"
GROUP = "metric-stream-statistics"
SERVICES = ["cloudwatch"]

_REFUSED = ("p0", "p100", "P99", "Average")
_ACCEPTED = ("p99", "p99.9", "p95")


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """AdditionalStatistics accepts open-interval percentiles (p95, p99, p99.9) and refuses p0, p100,
    an upper-case P99 and a standard statistic name (Average), each with InvalidParameterValue and
    leaving the stored p99 untouched.
    """
    cw = ctx.client("cloudwatch")
    firehose_arn, role_arn = _unbound_arns(ctx)
    name = _new_stream_name(ctx, "sim2real-mstrx-pct-")
    common = dict(Name=name, FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json")

    def stats(s: str) -> list[dict]:
        return [{"IncludeMetrics": [{"Namespace": "AWS/ECS", "MetricName": "CPUUtilization"}],
                 "AdditionalStatistics": [s]}]

    for good in _ACCEPTED:
        cw.put_metric_stream(**common, StatisticsConfigurations=stats(good))
        got = cw.get_metric_stream(Name=name)["StatisticsConfigurations"][0]["AdditionalStatistics"]
        assert got == [good], f"{good!r} must be accepted and stored; got {got!r}"

    cw.put_metric_stream(**common, StatisticsConfigurations=stats("p99"))
    for bad in _REFUSED:
        code, msg = _error(lambda b=bad: cw.put_metric_stream(**common, StatisticsConfigurations=stats(b)))
        assert code == "InvalidParameterValue", (
            f"AdditionalStatistics [{bad!r}] must be InvalidParameterValue; got {code!r}: {msg}"
        )
        want = f"Unsupported statistic {bad} for selected OutputFormat"
        assert msg == want, f"AdditionalStatistics [{bad!r}]: message {msg!r}, expected {want!r}"
    got = cw.get_metric_stream(Name=name)["StatisticsConfigurations"][0]["AdditionalStatistics"]
    assert got == ["p99"], f"refused statistics must leave the stored p99 alone; got {got!r}"


def _unbound_arns(ctx) -> tuple[str, str]:
    """A well-formed same-region Firehose ARN and role ARN that resolve to nothing.

    PutMetricStream validates the SHAPE and REGION of both ARNs but not that they resolve (measured:
    a stream on two unresolvable ARNs is created and reads State=running), so a configuration claim
    needs no delivery stream behind it. check_mstrx_stream_on_unresolvable_destination_or_wrongly_trusted_role_reads_running
    grades that leniency on its own, so a target that refuses it fails there for the right reason.
    """
    return (
        f"arn:aws:firehose:{ctx.region}:{ctx.account}:deliverystream/sim2real-mstrx-unbound",
        f"arn:aws:iam::{ctx.account}:role/sim2real-mstrx-unbound",
    )


def _new_stream_name(ctx, prefix: str) -> str:
    """A fresh stream name whose delete is registered before anything is created under it."""
    name = ctx.unique_name(prefix)
    ctx.on_cleanup(lambda: _drop_stream(ctx, name))
    return name


def _drop_stream(ctx, name: str) -> None:
    """Raises on failure; DeleteMetricStream on an absent name is a no-op."""
    ctx.client("cloudwatch").delete_metric_stream(Name=name)


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message") or ""
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _body(resp: dict) -> dict:
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
