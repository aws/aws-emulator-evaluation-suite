"""mstrx-one-name-in-two-regions-is-two-independent-streams."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mstrx-one-name-in-two-regions-is-two-independent-streams"
GROUP = "metric-stream-derivation"
SERVICES = ["cloudwatch"]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """Metric streams are regional: one name put in two regions yields two streams with
    region-qualified ARNs and independent filters, each region's list shows only its own, and
    deleting one leaves the other intact."""
    # Region literals: a second region distinct from ctx.region (the scenario's own region,
    # us-east-1, unless ctx.region is already there); the stream there is created and deleted here.
    other = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    home = ctx.client("cloudwatch")
    away = ctx.client("cloudwatch", region=other)
    name = _new_stream_name(ctx, "sim2real-mstrx-reg-")
    ctx.on_cleanup(lambda: _quiet_delete(away, name))

    fh_home, role = _unbound_arns(ctx)
    fh_away = fh_home.replace(f":{ctx.region}:", f":{other}:")
    arn_home = home.put_metric_stream(Name=name, FirehoseArn=fh_home, RoleArn=role, OutputFormat="json",
                                      ExcludeFilters=[{"Namespace": "AWS/EC2", "MetricNames": ["NetworkIn"]}])["Arn"]
    arn_away = away.put_metric_stream(Name=name, FirehoseArn=fh_away, RoleArn=role, OutputFormat="json",
                                      IncludeFilters=[{"Namespace": "AWS/Lambda"}])["Arn"]
    assert f":{ctx.region}:" in arn_home and f":{other}:" in arn_away and arn_home != arn_away, (
        f"one name in two regions must yield two region-qualified ARNs; got {arn_home!r} and {arn_away!r}"
    )

    doc_home, doc_away = home.get_metric_stream(Name=name), away.get_metric_stream(Name=name)
    assert doc_home.get("ExcludeFilters") == [{"Namespace": "AWS/EC2", "MetricNames": ["NetworkIn"]}] \
        and "IncludeFilters" not in doc_home, (
        f"the {ctx.region} stream must keep only its exclude filter; got {doc_home!r}"
    )
    assert doc_away.get("IncludeFilters") == [{"Namespace": "AWS/Lambda"}] and "ExcludeFilters" not in doc_away, (
        f"the {other} stream must keep only its include filter; got {doc_away!r}"
    )

    away.delete_metric_stream(Name=name)
    code, msg = _error(lambda: away.get_metric_stream(Name=name))
    assert code == "ResourceNotFoundException", f"the {other} stream must be gone after its delete; got {code!r}"
    # GetMetricStream answers not-found with an empty message.
    assert msg == "", f"GetMetricStream not-found message {msg!r}, expected ''"
    still = home.get_metric_stream(Name=name)
    assert still.get("Arn") == arn_home and still.get("ExcludeFilters") == doc_home.get("ExcludeFilters"), (
        f"deleting the {other} stream must not touch the {ctx.region} one; it now reads {still!r}"
    )


def _quiet_delete(client, name: str) -> None:
    """Raises on failure, so the runner records a leak; deleting an absent stream is a no-op."""
    client.delete_metric_stream(Name=name)


# ===== helpers =====
def _unbound_arns(ctx) -> tuple[str, str]:
    """A well-formed same-region Firehose ARN and role ARN that resolve to nothing.

    PutMetricStream validates the SHAPE and REGION of both ARNs but not that they resolve (measured:
    a stream on two unresolvable ARNs is created and reads State=running), so a configuration claim
    needs no delivery stream behind it.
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
    """Raises on failure, so the runner records a leak; DeleteMetricStream on an absent name is a no-op."""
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
