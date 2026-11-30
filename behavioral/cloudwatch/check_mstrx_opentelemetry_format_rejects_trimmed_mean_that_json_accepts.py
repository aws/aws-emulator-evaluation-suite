"""mstrx-opentelemetry-format-rejects-trimmed-mean-that-json-accepts."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mstrx-opentelemetry-format-rejects-trimmed-mean-that-json-accepts"
GROUP = "metric-stream-statistics"
SERVICES = ["cloudwatch"]

#: json accepts all of these; both OpenTelemetry formats accept only pNN.
_JSON_ONLY = ("TM(10%:90%)", "IQM", "WM(10%:90%)", "PR(10:20)", "TS(10%:90%)")
_OTEL = ("opentelemetry0.7", "opentelemetry1.0")


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """Legal AdditionalStatistics depend on OutputFormat: json stores trimmed means, IQM, WM, PR and
    TS; both OpenTelemetry formats refuse each with InvalidParameterValue and keep the p99 config.
    """
    cw = ctx.client("cloudwatch")
    firehose_arn, role_arn = _unbound_arns(ctx)
    name = _new_stream_name(ctx, "sim2real-mstrx-otl-")
    base = dict(Name=name, FirehoseArn=firehose_arn, RoleArn=role_arn,
                ExcludeFilters=[{"Namespace": "AWS/EC2", "MetricNames": ["CPUUtilization"]}])

    def stats(s: str) -> list[dict]:
        return [{"IncludeMetrics": [{"Namespace": "AWS/ECS", "MetricName": "CPUUtilization"}],
                 "AdditionalStatistics": [s]}]

    for stat in _JSON_ONLY:
        cw.put_metric_stream(**base, OutputFormat="json", StatisticsConfigurations=stats(stat))
        got = cw.get_metric_stream(Name=name)["StatisticsConfigurations"][0]["AdditionalStatistics"]
        assert got == [stat], f"json must accept and store {stat!r}; got {got!r}"

    for fmt in _OTEL:
        cw.put_metric_stream(**base, OutputFormat=fmt, StatisticsConfigurations=stats("p99"))
        doc = cw.get_metric_stream(Name=name)
        assert doc.get("OutputFormat") == fmt, f"control: {fmt} with p99 stored {doc.get('OutputFormat')!r}"
        for stat in _JSON_ONLY:
            code, msg = _error(lambda f=fmt, s=stat: cw.put_metric_stream(
                **base, OutputFormat=f, StatisticsConfigurations=stats(s)))
            assert code == "InvalidParameterValue", (
                f"{fmt} with {stat!r} must be InvalidParameterValue; got {code!r}: {msg}"
            )
            want = _otel_refusal(stat)
            assert msg == want, f"{fmt} with {stat!r}: message {msg!r}, expected {want!r}"
            kept = cw.get_metric_stream(Name=name)
            assert (kept.get("OutputFormat"), kept["StatisticsConfigurations"][0]["AdditionalStatistics"]) == (
                fmt, ["p99"]), (
                f"the refused {fmt} put with {stat!r} must leave the {fmt}/p99 control stored; got "
                f"{kept.get('OutputFormat')!r} {kept['StatisticsConfigurations']!r}"
            )


def _otel_refusal(stat: str) -> str:
    """The exact InvalidParameterValue message for a non-percentile statistic on an OpenTelemetry stream."""
    return f"Unsupported statistic {stat} for selected OutputFormat"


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
