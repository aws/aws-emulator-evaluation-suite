"""mstrx-include-only-stream-omits-exclude-filters-and-defaults-linked-accounts-false."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mstrx-include-only-stream-omits-exclude-filters-and-defaults-linked-accounts-false"
GROUP = "metric-stream-filters"
SERVICES = ["cloudwatch"]

#: Two namespace-only include filters and a p95 configuration on one metric from each namespace. IncludeLinkedAccountsMetrics is never sent.
_INCLUDE = [{"Namespace": "AWS/EC2"}, {"Namespace": "AWS/Lambda"}]
_STATS = [{"IncludeMetrics": [{"Namespace": "AWS/EC2", "MetricName": "CPUUtilization"},
                              {"Namespace": "AWS/Lambda", "MetricName": "Duration"}],
           "AdditionalStatistics": ["p95"]}]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """An include-only stream omits ExcludeFilters (not an empty list), keeps namespace-only filters
    free of MetricNames, and reads IncludeLinkedAccountsMetrics as the documented default False.
    """
    cw = ctx.client("cloudwatch")
    firehose_arn, role_arn = _unbound_arns(ctx)
    name = _new_stream_name(ctx, "sim2real-mstrx-inc-")
    cw.put_metric_stream(Name=name, FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json",
                         IncludeFilters=_INCLUDE, StatisticsConfigurations=_STATS)

    got = _body(cw.get_metric_stream(Name=name))
    assert "ExcludeFilters" not in got, (
        f"an include-only stream must OMIT ExcludeFilters; got {got.get('ExcludeFilters')!r}"
    )
    assert got.get("IncludeFilters") == _INCLUDE, (
        f"namespace-only include filters must round-trip with no MetricNames member; got "
        f"{got.get('IncludeFilters')!r}"
    )
    assert got.get("StatisticsConfigurations") == _STATS, (
        f"the two-metric p95 configuration must round-trip in order; got "
        f"{got.get('StatisticsConfigurations')!r}"
    )
    assert got.get("IncludeLinkedAccountsMetrics") is False, (
        f"an omitted IncludeLinkedAccountsMetrics must read back as the documented default False, "
        f"not absent; got {got.get('IncludeLinkedAccountsMetrics')!r}"
    )

    bare = _new_stream_name(ctx, "sim2real-mstrx-bare-")
    cw.put_metric_stream(Name=bare, FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json")
    plain = _body(cw.get_metric_stream(Name=bare))
    absent = [k for k in ("IncludeFilters", "ExcludeFilters", "StatisticsConfigurations") if k in plain]
    assert absent == [], (
        f"a stream with no filters and no statistics must omit all three members; it returned "
        f"{ {k: plain[k] for k in absent}!r}"
    )


def _unbound_arns(ctx) -> tuple[str, str]:
    """A well-formed same-region Firehose ARN and role ARN that resolve to nothing.

    PutMetricStream validates their shape and region but not that they resolve.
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
