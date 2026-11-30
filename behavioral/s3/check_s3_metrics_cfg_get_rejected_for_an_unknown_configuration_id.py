"""s3-metrics-cfg-get-rejected-for-an-unknown-configuration-id."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-metrics-cfg-get-rejected-for-an-unknown-configuration-id"
GROUP = "metrics-config-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Reading a metrics configuration id that was never written is NoSuchConfiguration, with its
    exact message, the list of ids unaffected by the failed read, and a sibling id still resolving
    with its filter intact."""
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-met-")

    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id="Real",
        MetricsConfiguration={"Id": "Real",
                              "Filter": {"Tag": {"Key": "priority", "Value": "high"}}})

    code, message = _error(
        lambda: s3.get_bucket_metrics_configuration(Bucket=bucket, Id="NeverWritten"))
    assert code == "NoSuchConfiguration", (
        f"reading a metrics configuration id that does not exist must raise NoSuchConfiguration; got "
        f"{code!r}. A 200 carrying just the requested id is a valid filter-less document, so this is "
        f"the one place the over-permissive answer is invisible"
    )
    assert message == "The specified configuration does not exist.", (
        f"NoSuchConfiguration must carry S3's own message; got {message!r}"
    )

    ids = _ids(s3, bucket)
    assert ids == ["Real"], (
        f"the effect must be absent: the failed read must not have created anything, so the bucket "
        f"should still list exactly ['Real']; it lists {ids!r}"
    )

    control = s3.get_bucket_metrics_configuration(
        Bucket=bucket, Id="Real")["MetricsConfiguration"]
    assert control.get("Filter") == {"Tag": {"Key": "priority", "Value": "high"}}, (
        f"the positive control must resolve the configuration that does exist with its tag filter "
        f"intact; got {control!r} — without it the rejection above is satisfied by an emulator whose "
        f"GetBucketMetricsConfiguration never succeeds"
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
    """The AWS (code, message) fn() raises; raises when the call unexpectedly SUCCEEDS."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A uniquely-named, tagged bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    # us-east-1 is named only because CreateBucket refuses a LocationConstraint there.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
