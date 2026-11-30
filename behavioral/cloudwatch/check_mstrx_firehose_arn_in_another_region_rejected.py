"""mstrx-firehose-arn-in-another-region-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mstrx-firehose-arn-in-another-region-rejected"
GROUP = "metric-stream-destination"
SERVICES = ["cloudwatch"]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """PutMetricStream refuses a Firehose ARN from another region with an exact
    InvalidParameterValue and creates no stream, while the same-region ARN is accepted and stored;
    CloudWatch checks the ARN's region, not whether it resolves."""
    cw = ctx.client("cloudwatch")
    firehose_arn, role_arn = _unbound_arns(ctx)
    # Any region other than ctx.region works; the ARN is only compared, never resolved.
    other = "eu-west-1" if ctx.region != "eu-west-1" else "us-east-1"
    foreign = firehose_arn.replace(f":{ctx.region}:", f":{other}:")
    assert foreign != firehose_arn, f"could not build a foreign-region ARN from {firehose_arn!r}"

    bad = _new_stream_name(ctx, "sim2real-mstrx-xr-")
    code, msg = _error(lambda: cw.put_metric_stream(
        Name=bad, FirehoseArn=foreign, RoleArn=role_arn, OutputFormat="json",
        ExcludeFilters=[{"Namespace": "AWS/EC2"}]))
    assert code == "InvalidParameterValue", (
        f"a Firehose ARN in {other} for a stream in {ctx.region} must be InvalidParameterValue; got "
        f"{code!r}: {msg}"
    )
    want = "FirehoseArn must be in the same region and AWS partition as the Metric Stream"
    assert msg == want, f"cross-region Firehose ARN: message {msg!r}, expected {want!r}"
    missing, missing_msg = _error(lambda: cw.get_metric_stream(Name=bad))
    assert missing == "ResourceNotFoundException", (
        f"the refused put must not create {bad!r}; GetMetricStream answered {missing!r}"
    )
    # GetMetricStream answers not-found with an empty message.
    assert missing_msg == "", f"GetMetricStream not-found message {missing_msg!r}, expected ''"

    good = _new_stream_name(ctx, "sim2real-mstrx-sr-")
    cw.put_metric_stream(Name=good, FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json",
                         ExcludeFilters=[{"Namespace": "AWS/EC2"}])
    assert cw.get_metric_stream(Name=good).get("FirehoseArn") == firehose_arn, (
        "the same-region control was not stored with its Firehose ARN"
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
    """Delete the stream; DeleteMetricStream on an absent name is a no-op, so failures propagate."""
    ctx.client("cloudwatch").delete_metric_stream(Name=name)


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
