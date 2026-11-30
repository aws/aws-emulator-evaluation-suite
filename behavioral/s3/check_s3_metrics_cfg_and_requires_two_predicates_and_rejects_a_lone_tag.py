"""s3-metrics-cfg-and-requires-two-predicates-and-rejects-a-lone-tag."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-metrics-cfg-and-requires-two-predicates-and-rejects-a-lone-tag"
GROUP = "metrics-config-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Filter.And needs at least TWO predicates: prefix-plus-one-tag is legal, one tag alone is not.

    The Smithy model allows a lone-tag And; S3 rejects it MalformedXML and stores nothing.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-met-")
    tag = {"Key": "priority", "Value": "high"}

    # Break exactly one thing: remove the prefix from an And that is otherwise the accepted control.
    # The controls below show the rule is on the predicate count, not the tag count.
    code, message = _rejection(
        lambda: s3.put_bucket_metrics_configuration(
            Bucket=bucket, Id="LoneTagAnd",
            MetricsConfiguration={"Id": "LoneTagAnd", "Filter": {"And": {"Tags": [tag]}}}))
    assert code == "MalformedXML", (
        f"an And filter carrying a single predicate must be rejected MalformedXML; got {code!r}. "
        f"Accepting it stores a filter shape real AWS would never have created, and the model alone "
        f"does not forbid it"
    )
    assert message == "The XML you provided was not well-formed or did not validate against our published schema", (
        f"MalformedXML must carry S3's own message; got {message!r}"
    )

    ids = _ids(s3, bucket)
    assert ids == [], (
        f"the effect must be absent: the rejected put must have stored nothing, so the bucket should "
        f"list no configurations; it lists {ids!r}"
    )

    # Control A: the SAME single tag, with a prefix beside it — two predicates, so it is legal.
    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id="PrefixAndOneTag",
        MetricsConfiguration={"Id": "PrefixAndOneTag",
                              "Filter": {"And": {"Prefix": "p/", "Tags": [tag]}}})
    stored = s3.get_bucket_metrics_configuration(
        Bucket=bucket, Id="PrefixAndOneTag")["MetricsConfiguration"]
    assert stored.get("Filter") == {"And": {"Prefix": "p/", "Tags": [tag]}}, (
        f"a prefix plus one tag is two predicates and must be accepted and round-trip verbatim; got "
        f"{stored!r} — this control is what proves the rejection above is about the predicate COUNT "
        f"and not about single-element tag lists"
    )

    # Control B: two tags and no prefix — also two predicates, also legal.
    second = {"Key": "team", "Value": "core"}
    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id="TwoTagsNoPrefix",
        MetricsConfiguration={"Id": "TwoTagsNoPrefix",
                              "Filter": {"And": {"Tags": [tag, second]}}})
    stored2 = s3.get_bucket_metrics_configuration(
        Bucket=bucket, Id="TwoTagsNoPrefix")["MetricsConfiguration"]
    assert stored2.get("Filter") == {"And": {"Tags": [tag, second]}}, (
        f"two tags with no prefix is two predicates and must be accepted; got {stored2!r}"
    )

    assert _ids(s3, bucket) == ["PrefixAndOneTag", "TwoTagsNoPrefix"], (
        f"exactly the two legal configurations must be stored and the rejected one must be absent; "
        f"the bucket lists {_ids(s3, bucket)!r}"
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
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
