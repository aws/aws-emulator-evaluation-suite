"""mstrx-empty-metric-names-list-reads-back-as-a-namespace-only-filter."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mstrx-empty-metric-names-list-reads-back-as-a-namespace-only-filter"
GROUP = "metric-stream-filters"
SERVICES = ["cloudwatch"]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """An exclude filter sent with `MetricNames: []` reads back from GetMetricStream as a
    namespace-only filter, identical to one sent with MetricNames omitted, so it excludes the
    whole namespace."""
    cw = ctx.client("cloudwatch")
    firehose_arn, role_arn = _unbound_arns(ctx)
    empty = _new_stream_name(ctx, "sim2real-mstrx-emp-")
    omitted = _new_stream_name(ctx, "sim2real-mstrx-omt-")
    cw.put_metric_stream(Name=empty, FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json",
                         ExcludeFilters=[{"Namespace": "AWS/EC2", "MetricNames": []}])
    cw.put_metric_stream(Name=omitted, FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json",
                         ExcludeFilters=[{"Namespace": "AWS/EC2"}])

    got_empty = cw.get_metric_stream(Name=empty).get("ExcludeFilters")
    got_omitted = cw.get_metric_stream(Name=omitted).get("ExcludeFilters")
    assert got_omitted == [{"Namespace": "AWS/EC2"}], (
        f"the control (MetricNames omitted) must read back namespace-only; got {got_omitted!r}"
    )
    assert got_empty == [{"Namespace": "AWS/EC2"}], (
        f"an exclude filter sent with an EMPTY MetricNames list must read back with the member "
        f"dropped, identical to the omitted form; got {got_empty!r}"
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
    """Return a fresh stream name whose delete is registered before the stream is created."""
    name = ctx.unique_name(prefix)
    ctx.on_cleanup(lambda: _drop_stream(ctx, name))
    return name


def _drop_stream(ctx, name: str) -> None:
    try:
        ctx.client("cloudwatch").delete_metric_stream(Name=name)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"could not delete metric stream {name}: {exc}") from exc


def _error(fn) -> tuple[str, str]:
    """Return the (code, message) of the ClientError fn() raises; a success fails the check."""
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
