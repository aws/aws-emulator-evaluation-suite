"""mstrx-exclude-filter-of-metric-names-without-a-namespace-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mstrx-exclude-filter-of-metric-names-without-a-namespace-rejected"
GROUP = "metric-stream-filters"
SERVICES = ["cloudwatch"]

#: The exact InvalidParameterValue message for an ExcludeFilters entry with MetricNames but no Namespace.
_NO_NAMESPACE_REFUSAL = (
    "Value null at 'ExcludeFilters.0.member.Namespace' failed to satisfy constraint: "
    "Member must not be null"
)


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """An ExcludeFilters entry naming MetricNames with no Namespace is refused with an exact
    InvalidParameterValue, creating no stream, even though the model marks Namespace optional;
    the same filter with its namespace is accepted and stored."""
    cw = ctx.client("cloudwatch")
    firehose_arn, role_arn = _unbound_arns(ctx)
    common = dict(FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json")
    bad = _new_stream_name(ctx, "sim2real-mstrx-nns-")
    code, msg = _error(lambda: cw.put_metric_stream(
        Name=bad, **common, ExcludeFilters=[{"MetricNames": ["CPUUtilization", "NetworkIn"]}]))
    assert code == "InvalidParameterValue", (
        f"an exclude filter with no Namespace must be InvalidParameterValue; got {code!r}: {msg}"
    )
    assert msg == _NO_NAMESPACE_REFUSAL, f"no-Namespace exclude filter: message {msg!r}, expected {_NO_NAMESPACE_REFUSAL!r}"
    missing, missing_msg = _error(lambda: cw.get_metric_stream(Name=bad))
    assert missing == "ResourceNotFoundException", (
        f"the refused put must not create {bad!r}; GetMetricStream answered {missing!r}"
    )
    assert missing_msg == "", f"GetMetricStream not-found message {missing_msg!r}, expected ''"

    good = _new_stream_name(ctx, "sim2real-mstrx-wns-")
    cw.put_metric_stream(Name=good, **common,
                         ExcludeFilters=[{"Namespace": "AWS/EC2", "MetricNames": ["CPUUtilization", "NetworkIn"]}])
    got = cw.get_metric_stream(Name=good).get("ExcludeFilters")
    assert got == [{"Namespace": "AWS/EC2", "MetricNames": ["CPUUtilization", "NetworkIn"]}], (
        f"the control (same filter with its namespace) must be stored; got {got!r}"
    )


def _unbound_arns(ctx) -> tuple[str, str]:
    """A well-formed same-region Firehose ARN and role ARN that resolve to nothing.

    PutMetricStream validates the shape and region of both ARNs but not that they resolve, so a
    configuration check needs no delivery stream behind it.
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
    """Delete the stream; DeleteMetricStream on an absent name is a no-op, so failures propagate."""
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
