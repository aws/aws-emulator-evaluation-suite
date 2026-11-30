"""mstrx-statistics-configuration-may-name-an-excluded-metric."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mstrx-statistics-configuration-may-name-an-excluded-metric"
GROUP = "metric-stream-statistics"
SERVICES = ["cloudwatch"]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """PutMetricStream does not cross-validate StatisticsConfigurations against the filters: a p99
    configuration on a metric the stream excludes, and a p95 one on a namespace outside its include
    filter, are both accepted and read back from GetMetricStream as written."""
    cw = ctx.client("cloudwatch")
    firehose_arn, role_arn = _unbound_arns(ctx)
    common = dict(FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json")
    on_excluded = [{"IncludeMetrics": [{"Namespace": "AWS/EC2", "MetricName": "CPUUtilization"}],
                    "AdditionalStatistics": ["p99"]}]
    off_included = [{"IncludeMetrics": [{"Namespace": "AWS/ECS", "MetricName": "CPUUtilization"}],
                     "AdditionalStatistics": ["p95"]}]

    excl = _new_stream_name(ctx, "sim2real-mstrx-sx-")
    cw.put_metric_stream(Name=excl, **common,
                         ExcludeFilters=[{"Namespace": "AWS/EC2", "MetricNames": ["CPUUtilization"]}],
                         StatisticsConfigurations=on_excluded)
    incl = _new_stream_name(ctx, "sim2real-mstrx-si-")
    cw.put_metric_stream(Name=incl, **common, IncludeFilters=[{"Namespace": "AWS/Lambda"}],
                         StatisticsConfigurations=off_included)

    got_x = cw.get_metric_stream(Name=excl)
    got_i = cw.get_metric_stream(Name=incl)
    assert got_x.get("StatisticsConfigurations") == on_excluded, (
        f"a p99 configuration on an excluded metric must be stored as written; got "
        f"{got_x.get('StatisticsConfigurations')!r}"
    )
    assert got_i.get("StatisticsConfigurations") == off_included, (
        f"a p95 configuration on a namespace outside the include filter must be stored as written; "
        f"got {got_i.get('StatisticsConfigurations')!r}"
    )


def _unbound_arns(ctx) -> tuple[str, str]:
    """A well-formed same-region Firehose ARN and role ARN that resolve to nothing.

    PutMetricStream validates the shape and region of both ARNs but not that they resolve, so a
    configuration claim needs no delivery stream behind it.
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
    try:
        ctx.client("cloudwatch").delete_metric_stream(Name=name)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"could not delete metric stream {name}: {exc}") from exc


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
