"""s3-metrics-cfg-put-rejected-when-the-document-id-differs-from-the-parameter."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-metrics-cfg-put-rejected-when-the-document-id-differs-from-the-parameter"
GROUP = "metrics-config-rejected"
SERVICES = ["s3"]

#: The exact message real AWS returns with this refusal.
_MALFORMED_XML_MSG = (
    'The XML you provided was not well-formed or did not validate against our '
    'published schema'
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A metrics ?id= / <Id> mismatch is MalformedXML (inventory: IdMismatch) and stores nothing.

    Matching ids are then accepted and the document round-trips.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-met-")
    doc = {"Id": "DocumentId", "Filter": {"Tag": {"Key": "priority", "Value": "high"}}}

    # Break exactly one thing: the parameter id. The document alone is valid.
    code, message = _error(
        lambda: s3.put_bucket_metrics_configuration(
            Bucket=bucket, Id="ParameterId", MetricsConfiguration=doc))
    assert code == "MalformedXML", (
        f"a metrics document id differing from the ?id= parameter must be rejected MalformedXML — the "
        f"inventory API answers the same mistake with IdMismatch, so a shared validator cannot serve "
        f"both; got {code!r}"
    )
    assert message == _MALFORMED_XML_MSG, (
        f"the MalformedXML refusal must carry the exact message {_MALFORMED_XML_MSG!r}; "
        f"got {message!r}"
    )

    ids = _ids(s3, bucket)
    assert ids == [], (
        f"the effect must be absent: the rejected put must have stored nothing under either id, so "
        f"the bucket should list no configurations; it lists {ids!r}"
    )

    # Positive control in the same file: matching ids are accepted and the document round-trips.
    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id="DocumentId", MetricsConfiguration=doc)
    stored = s3.get_bucket_metrics_configuration(
        Bucket=bucket, Id="DocumentId")["MetricsConfiguration"]
    assert stored == doc, (
        f"the control put with matching ids must be accepted and round-trip as {doc!r}; got "
        f"{stored!r} — without it the rejection above is satisfied by an emulator whose put never "
        f"succeeds"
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
