"""mstrx-tags-apply-at-create-and-are-ignored-on-an-update-put."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mstrx-tags-apply-at-create-and-are-ignored-on-an-update-put"
GROUP = "metric-stream-tags"
SERVICES = ["cloudwatch"]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """PutMetricStream's Tags apply only when the call CREATES the stream: a second put carrying
    different tags updates the configuration and leaves the tag set alone, while TagResource adds.
    """
    cw = ctx.client("cloudwatch")
    firehose_arn, role_arn = _unbound_arns(ctx)
    name = _new_stream_name(ctx, "sim2real-mstrx-tag-")
    common = dict(Name=name, FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json")
    arn = cw.put_metric_stream(**common, ExcludeFilters=[{"Namespace": "AWS/EC2"}],
                               Tags=[{"Key": "team", "Value": "observability"}])["Arn"]

    def tag_map() -> dict:
        return {t["Key"]: t["Value"] for t in cw.list_tags_for_resource(ResourceARN=arn).get("Tags") or []}

    assert tag_map() == {"team": "observability"}, f"create-time tags must apply; got {tag_map()!r}"

    cw.put_metric_stream(**common, ExcludeFilters=[{"Namespace": "AWS/EC2", "MetricNames": ["NetworkIn"]}],
                         Tags=[{"Key": "team", "Value": "changed"}, {"Key": "extra", "Value": "x"}])
    after = cw.get_metric_stream(Name=name)
    assert after.get("ExcludeFilters") == [{"Namespace": "AWS/EC2", "MetricNames": ["NetworkIn"]}], (
        f"the update put must still apply its filter change; got {after.get('ExcludeFilters')!r}"
    )
    assert tag_map() == {"team": "observability"}, (
        f"Tags on a put that UPDATES an existing stream must be ignored; the tag set became {tag_map()!r}"
    )

    cw.tag_resource(ResourceARN=arn, Tags=[{"Key": "extra", "Value": "x"}])
    assert tag_map() == {"team": "observability", "extra": "x"}, (
        f"TagResource must add to the existing set; got {tag_map()!r}"
    )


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
