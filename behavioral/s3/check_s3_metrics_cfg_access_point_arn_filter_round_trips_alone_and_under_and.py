"""s3-metrics-cfg-access-point-arn-filter-round-trips-alone-and-under-and."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-metrics-cfg-access-point-arn-filter-round-trips-alone-and-under-and"
GROUP = "metrics-config-representation"
SERVICES = ["s3", "s3control"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """An access-point-ARN filter reads back alone as Filter.AccessPointArn, as And beside a prefix, and is refused beside one with no And.

    AccessPointArn is a documented filter arm like Prefix and Tag, and it combines with a second predicate only inside And — never flattened directly beside it.
    """
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")
    bucket = _make_bucket(ctx, s3, "sim2real-met-ap-")
    ap_name = ctx.unique_name("sim2real-met-ap-")
    ap_arn = s3c.create_access_point(
        AccountId=ctx.account, Name=ap_name, Bucket=bucket,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AccessPointArn"]
    ctx.on_cleanup(_teardown(lambda: s3c.delete_access_point(AccountId=ctx.account, Name=ap_name),
                             "NoSuchAccessPoint"))
    assert ap_arn == f"arn:aws:s3:{ctx.region}:{ctx.account}:accesspoint/{ap_name}", (
        f"CreateAccessPoint returned an ARN not built from region, account and name: {ap_arn!r}"
    )

    want = {
        "ByAccessPoint": {"AccessPointArn": ap_arn},
        "ByAccessPointAndPrefix": {"And": {"Prefix": "reports/", "AccessPointArn": ap_arn}},
    }
    for cfg_id, filt in want.items():
        s3.put_bucket_metrics_configuration(
            Bucket=bucket, Id=cfg_id, MetricsConfiguration={"Id": cfg_id, "Filter": filt})

    # Break exactly one thing: the same two predicates as ByAccessPointAndPrefix, but flattened
    # beside each other instead of wrapped in And. There is no valid input to restore to.
    code, message = _rejection(
        lambda: s3.put_bucket_metrics_configuration(
            Bucket=bucket, Id="ByAccessPointPlusPrefix",
            MetricsConfiguration={"Id": "ByAccessPointPlusPrefix",
                                  "Filter": {"AccessPointArn": ap_arn, "Prefix": "reports/"}}))
    assert code == "MalformedXML", (
        f"an AccessPointArn beside a Prefix with no And wrapper must be rejected MalformedXML, the "
        f"same way an AccessPointArn beside a Tag with no And is; got {code!r}"
    )
    assert message == "The XML you provided was not well-formed or did not validate against our published schema", (
        f"MalformedXML must carry S3's own message; got {message!r}"
    )

    for cfg_id, filt in want.items():
        got = s3.get_bucket_metrics_configuration(Bucket=bucket, Id=cfg_id)["MetricsConfiguration"]
        assert got == {"Id": cfg_id, "Filter": filt}, (
            f"GetBucketMetricsConfiguration({cfg_id!r}) must return Filter {filt!r}; got {got!r}"
        )

    listed = {c["Id"]: c.get("Filter") for c in _configs(s3, bucket)}
    assert listed == want, (
        f"ListBucketMetricsConfigurations must carry each filter arm as written, and the rejected "
        f"ByAccessPointPlusPrefix put must have stored nothing: expected {want!r}, got {listed!r}"
    )


def _configs(s3, bucket: str) -> list[dict]:
    """Every metrics configuration, following NextContinuationToken."""
    out: list[dict] = []
    kwargs = {"Bucket": bucket}
    while True:
        resp = s3.list_bucket_metrics_configurations(**kwargs)
        out += resp.get("MetricsConfigurationList") or []
        if not resp.get("IsTruncated"):
            return out
        kwargs["ContinuationToken"] = resp["NextContinuationToken"]


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_bucket(ctx, s3, prefix: str) -> str:
    """Create a tagged bucket under a minted name and register its teardown at once."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because CreateBucket refuses a LocationConstraint there.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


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
