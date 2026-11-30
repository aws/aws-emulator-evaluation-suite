"""s3-metrics-cfg-put-rejected-for-a-filter-carrying-both-tag-and-and."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-metrics-cfg-put-rejected-for-a-filter-carrying-both-tag-and-and"
GROUP = "metrics-config-rejected"
SERVICES = ["s3"]

#: The exact message real AWS returns with this refusal.
_MALFORMED_XML_MSG = (
    'The XML you provided was not well-formed or did not validate against our '
    'published schema'
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """MetricsFilter is a UNION: Prefix, Tag and And are mutually exclusive, and two at once is MalformedXML.

    The Smithy model allows a document setting two members at once; only the service forbids it, and
    an emulator that accepts it stores a configuration whose scope is undefined.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-met-")
    tag = {"Key": "priority", "Value": "high"}

    # Break exactly one thing: add an And beside a Tag that is otherwise the accepted control.
    code, message = _rejection(
        lambda: s3.put_bucket_metrics_configuration(
            Bucket=bucket, Id="BothMembers",
            MetricsConfiguration={"Id": "BothMembers", "Filter": {
                "Tag": tag,
                "And": {"Prefix": "p/", "Tags": [{"Key": "team", "Value": "core"}]}}}))
    assert code == "MalformedXML", (
        f"a filter setting both Tag and And must be rejected MalformedXML; got {code!r}. Accepting it "
        f"stores a configuration whose scope is undefined and which a tag predicate then "
        f"counts as tag-filtered"
    )
    assert message == _MALFORMED_XML_MSG, (
        f"the MalformedXML refusal must carry the exact message {_MALFORMED_XML_MSG!r}; got {message!r}"
    )

    ids = _ids(s3, bucket)
    assert ids == [], (
        f"the effect must be absent: the rejected put must have stored nothing, so the bucket should "
        f"list no configurations; it lists {ids!r}"
    )

    # Positive control in the same file: the same tag ALONE is accepted and round-trips.
    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id="TagOnly",
        MetricsConfiguration={"Id": "TagOnly", "Filter": {"Tag": tag}})
    stored = s3.get_bucket_metrics_configuration(
        Bucket=bucket, Id="TagOnly")["MetricsConfiguration"]
    assert stored.get("Filter") == {"Tag": tag}, (
        f"the control put with exactly one filter member must be accepted and round-trip as "
        f"{{'Tag': {tag!r}}}; got {stored!r} — without it the rejection above is satisfied by an "
        f"emulator that refuses every filter"
    )
    assert _ids(s3, bucket) == ["TagOnly"], (
        f"exactly the control configuration must be stored; the bucket lists {_ids(s3, bucket)!r}"
    )


def _ids(s3, bucket: str) -> list[str]:
    """Every configuration Id, sorted, following ContinuationToken (100 documents per page)."""
    ids: list[str] = []
    token = None
    while True:
        kwargs = {"Bucket": bucket}
        if token:
            kwargs["ContinuationToken"] = token
        resp = s3.list_bucket_metrics_configurations(**kwargs)
        ids += [c["Id"] for c in resp.get("MetricsConfigurationList") or []]
        if not resp.get("IsTruncated"):
            return sorted(ids)
        token = resp["NextContinuationToken"]


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A uniquely-named bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
        return
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
