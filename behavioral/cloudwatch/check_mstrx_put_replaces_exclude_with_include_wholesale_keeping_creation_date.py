"""mstrx-put-replaces-exclude-with-include-wholesale-keeping-creation-date."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mstrx-put-replaces-exclude-with-include-wholesale-keeping-creation-date"
GROUP = "metric-stream-filters"
SERVICES = ["cloudwatch"]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """PutMetricStream on an existing name REPLACES the configuration: switching to an include
    filter drops the exclude filter and statistics configuration (no merge), keeps CreationDate
    and the ARN, and advances LastUpdateDate."""
    cw = ctx.client("cloudwatch")
    firehose_arn, role_arn = _unbound_arns(ctx)
    name = _new_stream_name(ctx, "sim2real-mstrx-rpl-")
    common = dict(Name=name, FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json")
    cw.put_metric_stream(
        **common,
        ExcludeFilters=[{"Namespace": "AWS/EC2", "MetricNames": ["CPUUtilization", "NetworkIn"]}],
        StatisticsConfigurations=[{"IncludeMetrics": [{"Namespace": "AWS/ECS",
                                                       "MetricName": "CPUUtilization"}],
                                   "AdditionalStatistics": ["p99"]}],
    )
    before = cw.get_metric_stream(Name=name)
    assert "ExcludeFilters" in before and "StatisticsConfigurations" in before, (
        f"the first put must store both members; got {sorted(before)!r}"
    )

    cw.put_metric_stream(**common, IncludeFilters=[{"Namespace": "AWS/EC2"}])
    after = cw.get_metric_stream(Name=name)
    assert after.get("IncludeFilters") == [{"Namespace": "AWS/EC2"}], (
        f"the second put's include filter must be stored; got {after.get('IncludeFilters')!r}"
    )
    leaked = [k for k in ("ExcludeFilters", "StatisticsConfigurations") if k in after]
    assert leaked == [], (
        f"a put REPLACES the configuration; members the second put did not send survived: "
        f"{ {k: after[k] for k in leaked}!r}"
    )
    assert after["CreationDate"] == before["CreationDate"], (
        f"an update must keep CreationDate; {before['CreationDate']!r} became {after['CreationDate']!r}"
    )
    assert after["LastUpdateDate"] > before["LastUpdateDate"], (
        f"an update must advance LastUpdateDate; {before['LastUpdateDate']!r} -> "
        f"{after['LastUpdateDate']!r}"
    )
    assert after["Arn"] == before["Arn"], f"the ARN changed across an update: {after['Arn']!r}"


def _unbound_arns(ctx) -> tuple[str, str]:
    """A well-formed same-region Firehose ARN and role ARN that resolve to nothing.

    PutMetricStream validates the shape and region of both ARNs but not that they resolve.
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
