"""s3-analytics-xacct-bucket-walk-finds-the-foreign-export-on-one-bucket."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-analytics-xacct-bucket-walk-finds-the-foreign-export-on-one-bucket"
GROUP = "analytics-export-derivation"
SERVICES = ["s3"]

#: The foreign account the export declares.
_FOREIGN = "1" * 12


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Walking ListBuckets and each bucket's analytics list finds the foreign export on exactly one bucket.

    State must be keyed per bucket: of three buckets holding a foreign export, an owner-named export
    and no export at all, the walk must find the foreign one only where it lives.
    """
    s3 = ctx.client("s3")
    owner = _owner(ctx)
    token = ctx.unique_name("sim2real-scn-anaw-")
    buckets = {role: _named_bucket(ctx, s3, f"{token}-{role}") for role in ("xacct", "owner", "bare")}
    dest = _dest_arn(ctx, "walk")
    s3.put_bucket_analytics_configuration(
        Bucket=buckets["xacct"], Id="Shared",
        AnalyticsConfiguration=_export_cfg("Shared", dest, account=_FOREIGN))
    s3.put_bucket_analytics_configuration(
        Bucket=buckets["owner"], Id="Shared",
        AnalyticsConfiguration=_export_cfg("Shared", dest, account=owner))

    # Step 1 of the walk: the account's buckets, paginated.
    names = sorted(n for n in _all_bucket_names(s3) if n.startswith(token + "-"))
    assert names == sorted(buckets.values()), (
        f"ListBuckets must enumerate the three buckets this check created; under {token!r} it lists "
        f"{names!r}"
    )

    # Step 2: each bucket's configurations through the predicate.
    found = {name: _cross_account(_configs(s3, name), owner) for name in names}
    hits = {name: h for name, h in found.items() if h}
    assert hits == {buckets["xacct"]: [("Shared", _FOREIGN)]}, (
        f"the walk must find the foreign export on exactly the one bucket that holds it — the SAME Id "
        f"on the owner-account bucket must not match, and the bare bucket has nothing; per bucket it "
        f"found {found!r}"
    )


def _named_bucket(ctx, s3, name: str) -> str:
    """A bucket with an exact (already unique) name, teardown registered immediately."""
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _all_bucket_names(s3) -> list[str]:
    """Every bucket in the account, following ContinuationToken (ListBuckets paginates)."""
    names: list[str] = []
    token = None
    while True:
        resp = s3.list_buckets(**({"ContinuationToken": token} if token else {}))
        names += [b["Name"] for b in resp.get("Buckets") or []]
        token = resp.get("ContinuationToken")
        if not token:
            return names


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket.

    Analytics configurations go with the bucket, so they are not deleted one by one.
    """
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


def _configs(s3, bucket: str) -> list[dict]:
    """Every analytics configuration on the bucket, following NextContinuationToken.

    Hand-rolled because neither boto3 nor the aws CLI defines a paginator for this operation
    (`can_paginate("list_bucket_analytics_configurations")` is False), and a page holds 100 documents.
    """
    out: list[dict] = []
    token = None
    while True:
        kwargs = {"Bucket": bucket}
        if token:
            kwargs["ContinuationToken"] = token
        resp = s3.list_bucket_analytics_configurations(**kwargs)
        out += resp.get("AnalyticsConfigurationList") or []
        if not resp.get("IsTruncated"):
            return out
        token = resp["NextContinuationToken"]


def _export_cfg(cfg_id: str, dest_arn: str, account: str | None = None,
                prefix: str | None = None, filt: dict | None = None) -> dict:
    """An analytics configuration exporting CSV to `dest_arn`; `account`/`prefix`/`filt` only when given.

    Each optional member is OMITTED rather than sent empty when not given, because omission is what
    several of these checks are about.
    """
    s3dest: dict = {"Format": "CSV", "Bucket": dest_arn}
    if account is not None:
        s3dest["BucketAccountId"] = account
    if prefix is not None:
        s3dest["Prefix"] = prefix
    cfg: dict = {
        "Id": cfg_id,
        "StorageClassAnalysis": {"DataExport": {
            "OutputSchemaVersion": "V_1",
            "Destination": {"S3BucketDestination": s3dest},
        }},
    }
    if filt is not None:
        cfg["Filter"] = filt
    return cfg


def _dest_arn(ctx, label: str) -> str:
    """A destination bucket ARN for a bucket that is never created.

    Measured on real AWS: PutBucketAnalyticsConfiguration does not resolve the destination, so a
    cross-account export can be declared without access to the other account — which is the only way
    a sandbox can hold one at all.
    """
    return f"arn:aws:s3:::{ctx.unique_name('sim2real-scn-ana-dst-' + label + '-')}"


def _owner(ctx) -> str:
    """The account that owns the buckets this check creates — the left side of the predicate."""
    return ctx.client("sts").get_caller_identity()["Account"]


def _cross_account(configs: list[dict], owner: str) -> list[tuple[str, str]]:
    """The predicate, structurally: (Id, BucketAccountId) for every configuration whose export
    destination declares a BucketAccountId that is present AND differs from the owning account.

    Spelled out field by field rather than as a JMESPath string so the check, not a query
    engine, decides what "absent" means: a missing BucketAccountId is NOT cross-account.
    """
    hits = []
    for cfg in configs:
        dest = (((cfg.get("StorageClassAnalysis") or {}).get("DataExport") or {})
                .get("Destination") or {}).get("S3BucketDestination") or {}
        acct = dest.get("BucketAccountId")
        if acct is not None and acct != owner:
            hits.append((cfg["Id"], acct))
    return sorted(hits)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
