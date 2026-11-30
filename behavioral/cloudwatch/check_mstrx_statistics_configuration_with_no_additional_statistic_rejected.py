"""mstrx-statistics-configuration-with-no-additional-statistic-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mstrx-statistics-configuration-with-no-additional-statistic-rejected"
GROUP = "metric-stream-statistics"
SERVICES = ["cloudwatch"]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A statistics configuration with an EMPTY AdditionalStatistics list is refused with
    InvalidParameterValue and creates nothing — unlike an empty MetricNames list on a filter, which
    is silently accepted and normalised away.
    """
    cw = ctx.client("cloudwatch")
    firehose_arn, role_arn = _unbound_arns(ctx)
    common = dict(FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json",
                  Tags=[{"Key": "sim2real", "Value": CHECK}])
    bad = _new_stream_name(ctx, "sim2real-mstrx-nas-")
    code, msg = _error(lambda: cw.put_metric_stream(
        Name=bad, **common, ExcludeFilters=[{"Namespace": "AWS/EC2", "MetricNames": []}],
        StatisticsConfigurations=[{"IncludeMetrics": [{"Namespace": "AWS/ECS",
                                                       "MetricName": "CPUUtilization"}],
                                   "AdditionalStatistics": []}]))
    assert code == "InvalidParameterValue", (
        f"an empty AdditionalStatistics list must be InvalidParameterValue; got {code!r}: {msg}"
    )
    assert msg == "AdditionalStatistics less than 1", (
        f"expected the exact empty-AdditionalStatistics message, got {msg!r}"
    )
    missing, missing_msg = _error(lambda: cw.get_metric_stream(Name=bad))
    assert missing == "ResourceNotFoundException", (
        f"the refused put must not create {bad!r}; GetMetricStream answered {missing!r}"
    )
    assert missing_msg == "", f"expected an empty message for the absent stream, got {missing_msg!r}"

    good = _new_stream_name(ctx, "sim2real-mstrx-oas-")
    cw.put_metric_stream(Name=good, **common, ExcludeFilters=[{"Namespace": "AWS/EC2", "MetricNames": []}])
    assert cw.get_metric_stream(Name=good).get("ExcludeFilters") == [{"Namespace": "AWS/EC2"}], (
        "control: the same request without the statistics configuration must be accepted"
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
