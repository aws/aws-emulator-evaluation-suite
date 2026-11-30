"""s3-metrics-cfg-put-rejected-for-an-empty-filter."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-metrics-cfg-put-rejected-for-an-empty-filter"
GROUP = "metrics-config-rejected"
SERVICES = ["s3"]

#: The exact message real AWS returns with this refusal.
_MALFORMED_XML_MSG = (
    "The XML you provided was not well-formed or did not validate against our "
    "published schema"
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Filter with no member at all is MalformedXML, and a rejected re-put under an id that
    already holds a configuration leaves that document byte-for-byte untouched — there is no write
    at all, not a merge gone wrong.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-met-")

    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id="Existing",
        MetricsConfiguration={"Id": "Existing", "Filter": {"Prefix": "keep/"}})
    before = s3.get_bucket_metrics_configuration(
        Bucket=bucket, Id="Existing")["MetricsConfiguration"]
    assert before == {"Id": "Existing", "Filter": {"Prefix": "keep/"}}, (
        f"setup must land the prefix filter before a rejected re-put can be shown not to disturb it; "
        f"the first write read back as {before!r}"
    )

    # Break exactly one thing: re-put the SAME id with an empty Filter member.
    code, message = _error(
        lambda: s3.put_bucket_metrics_configuration(
            Bucket=bucket, Id="Existing",
            MetricsConfiguration={"Id": "Existing", "Filter": {}}))
    assert code == "MalformedXML", (
        f"a Filter with no member must be rejected MalformedXML; got {code!r}. Accepting it puts a "
        f"`Filter: {{}}` document into the account, which is precisely what makes a whole-bucket "
        f"configuration read as filtered"
    )
    assert message == _MALFORMED_XML_MSG, (
        f"the MalformedXML refusal must carry the exact message {_MALFORMED_XML_MSG!r}; "
        f"got {message!r}"
    )

    after = s3.get_bucket_metrics_configuration(
        Bucket=bucket, Id="Existing")["MetricsConfiguration"]
    assert after == before, (
        f"a rejected put is not a partial write: the existing document under the same id must come "
        f"back byte-for-byte unchanged at {before!r}; it now reads {after!r}"
    )

    ids = _ids(s3, bucket)
    assert ids == ["Existing"], (
        f"the rejected put must neither add nor remove a configuration: the bucket should still list "
        f"exactly ['Existing']; it lists {ids!r}"
    )

    # Restore, with the identical call now succeeding: the correctly-spelled edit (member omitted,
    # not an empty Filter) still replaces the document after the rejected attempt, so the rejection
    # left no residue that would corrupt or block the next legitimate write.
    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id="Existing", MetricsConfiguration={"Id": "Existing"})
    restored = s3.get_bucket_metrics_configuration(
        Bucket=bucket, Id="Existing")["MetricsConfiguration"]
    assert restored == {"Id": "Existing"}, (
        f"the correctly-spelled edit (no Filter member) must still succeed and replace the prefix "
        f"filter after the rejected empty-Filter attempt; got {restored!r}"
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


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises AssertionError on SUCCESS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error to read")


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
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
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
