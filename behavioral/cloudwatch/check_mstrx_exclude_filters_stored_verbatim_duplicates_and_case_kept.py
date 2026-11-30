"""mstrx-exclude-filters-stored-verbatim-duplicates-and-case-kept."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mstrx-exclude-filters-stored-verbatim-duplicates-and-case-kept"
GROUP = "metric-stream-filters"
SERVICES = ["cloudwatch"]

#: Three filters a normalising store would rewrite: the same namespace twice, a lower-cased spelling
#: of an AWS namespace (namespaces are case-sensitive), and a repeated metric name.
_FILTERS = [
    {"Namespace": "AWS/EC2", "MetricNames": ["NetworkIn", "CPUUtilization", "NetworkIn"]},
    {"Namespace": "AWS/EC2"},
    {"Namespace": "aws/ec2", "MetricNames": ["DiskReadBytes"]},
]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """GetMetricStream returns ExcludeFilters exactly as written: a repeated namespace and a repeated
    metric name are kept, the order is unchanged, and a lower-cased namespace is not case-folded."""
    cw = ctx.client("cloudwatch")
    firehose_arn, role_arn = _unbound_arns(ctx)
    name = _new_stream_name(ctx, "sim2real-mstrx-vrb-")
    cw.put_metric_stream(Name=name, FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json",
                         ExcludeFilters=_FILTERS)
    got = cw.get_metric_stream(Name=name).get("ExcludeFilters")
    assert isinstance(got, list) and len(got) == 3, (
        f"three filters were written, including a repeated namespace; got {got!r}"
    )
    assert got == _FILTERS, f"exclude filters must be stored verbatim; wrote {_FILTERS!r}, read {got!r}"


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
