"""mstrx-update-with-include-and-exclude-rejected-and-stored-config-kept."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mstrx-update-with-include-and-exclude-rejected-and-stored-config-kept"
GROUP = "metric-stream-filters"
SERVICES = ["cloudwatch"]

_FILTER = [{"Namespace": "AWS/EC2", "MetricNames": ["CPUUtilization", "NetworkIn"]}]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A put that would give an EXISTING exclude stream both filter polarities is refused with
    InvalidParameterCombination, and the stream's stored exclude filter, State and LastUpdateDate
    stay untouched by the rejected update.
    """
    cw = ctx.client("cloudwatch")
    firehose_arn, role_arn = _unbound_arns(ctx)
    name = _new_stream_name(ctx, "sim2real-mstrx-ie-")
    common = dict(Name=name, FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json")
    cw.put_metric_stream(**common, ExcludeFilters=_FILTER, Tags=[{"Key": "sim2real", "Value": CHECK}])
    before = cw.get_metric_stream(Name=name)
    assert before.get("ExcludeFilters") == _FILTER, f"control put stored {before.get('ExcludeFilters')!r}"

    code, msg = _error(lambda: cw.put_metric_stream(
        **common, ExcludeFilters=_FILTER, IncludeFilters=[{"Namespace": "AWS/Lambda"}]))
    expected_msg = "IncludeFilters and ExcludeFilters cannot both be present"
    assert (code, msg) == ("InvalidParameterCombination", expected_msg), (
        f"include and exclude filters together must be InvalidParameterCombination: "
        f"{expected_msg!r}; got {code!r}: {msg!r}"
    )

    after = cw.get_metric_stream(Name=name)
    assert "IncludeFilters" not in after, (
        f"the refused update leaked its include filter into the stream: {after.get('IncludeFilters')!r}"
    )
    assert after.get("ExcludeFilters") == _FILTER, (
        f"the refused update changed the stored exclude filter to {after.get('ExcludeFilters')!r}"
    )
    assert after.get("LastUpdateDate") == before.get("LastUpdateDate"), (
        f"a refused update must not advance LastUpdateDate: {before.get('LastUpdateDate')!r} -> "
        f"{after.get('LastUpdateDate')!r}"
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
    ctx.client("cloudwatch").delete_metric_stream(Name=name)


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message") or ""
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
