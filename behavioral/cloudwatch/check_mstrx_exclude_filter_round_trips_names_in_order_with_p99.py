"""mstrx-exclude-filter-round-trips-names-in-order-with-p99."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mstrx-exclude-filter-round-trips-names-in-order-with-p99"
GROUP = "metric-stream-filters"
SERVICES = ["cloudwatch"]

#: The scenario's exclude stream, value for value: five AWS/EC2 metric names in a deliberate order and
#: one p99 statistics configuration on an AWS/ECS metric.
_EXCLUDED = ["CPUUtilization", "NetworkIn", "NetworkOut", "DiskReadBytes", "DiskWriteBytes"]
_STATS = [{"IncludeMetrics": [{"Namespace": "AWS/ECS", "MetricName": "CPUUtilization"}],
           "AdditionalStatistics": ["p99"]}]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """An exclude-filter stream reads back exactly as written: its five metric names in the order
    given, the p99 statistics configuration as a nested list-of-maps, and IncludeFilters ABSENT
    rather than an empty list — the shape a caller's result depends on."""
    cw = ctx.client("cloudwatch")
    firehose_arn, role_arn = _unbound_arns(ctx)
    name = _new_stream_name(ctx, "sim2real-mstrx-rt-")

    arn = cw.put_metric_stream(
        Name=name, FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json",
        ExcludeFilters=[{"Namespace": "AWS/EC2", "MetricNames": list(_EXCLUDED)}],
        StatisticsConfigurations=_STATS, IncludeLinkedAccountsMetrics=False,
    )["Arn"]
    assert arn.endswith(f":metric-stream/{name}"), f"PutMetricStream returned {arn!r} for {name!r}"

    got = _body(cw.get_metric_stream(Name=name))
    assert got.get("Name") == name and got.get("Arn") == arn, (
        f"GetMetricStream identifies the stream as {got.get('Name')!r}/{got.get('Arn')!r}, the put "
        f"returned {name!r}/{arn!r}"
    )
    assert got.get("ExcludeFilters") == [{"Namespace": "AWS/EC2", "MetricNames": _EXCLUDED}], (
        f"the exclude filter must round-trip with its metric names in the order written; got "
        f"{got.get('ExcludeFilters')!r}"
    )
    assert "IncludeFilters" not in got, (
        f"a stream given only ExcludeFilters must OMIT IncludeFilters, not return "
        f"{got.get('IncludeFilters')!r}"
    )
    assert got.get("StatisticsConfigurations") == _STATS, (
        f"the p99 statistics configuration must round-trip as written; got "
        f"{got.get('StatisticsConfigurations')!r}"
    )
    assert (got.get("FirehoseArn"), got.get("RoleArn")) == (firehose_arn, role_arn), (
        f"destination ARNs changed on the way back: {got.get('FirehoseArn')!r}, {got.get('RoleArn')!r}"
    )
    assert got.get("OutputFormat") == "json", f"OutputFormat came back {got.get('OutputFormat')!r}"
    assert got.get("IncludeLinkedAccountsMetrics") is False, (
        f"IncludeLinkedAccountsMetrics must read back as the boolean False; got "
        f"{got.get('IncludeLinkedAccountsMetrics')!r}"
    )
    assert got.get("State") == "running", f"a new stream must read State=running; got {got.get('State')!r}"
    assert got.get("CreationDate") == got.get("LastUpdateDate"), (
        f"a never-updated stream must carry LastUpdateDate == CreationDate; got "
        f"{got.get('CreationDate')!r} / {got.get('LastUpdateDate')!r}"
    )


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
    """DeleteMetricStream has no not-found error to catch; a failed delete raises."""
    ctx.client("cloudwatch").delete_metric_stream(Name=name)


def _body(resp: dict) -> dict:
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
