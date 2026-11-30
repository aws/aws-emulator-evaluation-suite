"""s3-inventory-schedule-and-included-object-versions-round-trip."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-inventory-schedule-and-included-object-versions-round-trip"
GROUP = "inventory-config-representation"
SERVICES = ["s3"]

#: Both legal points of each enum, paired so a hardcoded default cannot satisfy both arms. The
#: estate's shape is the (Daily, Current) corner; (Weekly, All) is this check's discriminator.
_ARMS = {
    "DailyCurrent": ("Daily", "Current"),
    "WeeklyAll": ("Weekly", "All"),
}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Schedule stays the nested map {"Frequency": ...}, not CloudFormation's flattened
    `ScheduleFrequency` string, and IncludedObjectVersions round-trips at both of its legal enum
    values, read back from one bucket in one call — so a hardcoded Daily/Current default cannot pass.
    """
    s3 = ctx.client("s3")

    dest = _new_bucket(ctx, s3, "sim2real-scn-inv-dst-")
    src = _new_bucket(ctx, s3, "sim2real-scn-inv-src-")
    dest_arn = f"arn:aws:s3:::{dest}"

    for cfg_id, (freq, versions) in _ARMS.items():
        s3.put_bucket_inventory_configuration(
            Bucket=src, Id=cfg_id,
            InventoryConfiguration={
                "Id": cfg_id,
                "IsEnabled": True,
                "IncludedObjectVersions": versions,
                "Schedule": {"Frequency": freq},
                "Destination": {"S3BucketDestination": {"Bucket": dest_arn, "Format": "CSV"}},
            },
        )

    by_id = _configs_by_id(s3, src)
    assert sorted(by_id) == sorted(_ARMS), (
        f"the bucket must carry exactly {sorted(_ARMS)!r}; it reports {sorted(by_id)!r}"
    )

    for cfg_id, (freq, versions) in _ARMS.items():
        cfg = by_id[cfg_id]
        assert cfg.get("Schedule") == {"Frequency": freq}, (
            f"{cfg_id}'s Schedule must round-trip as the nested map {{'Frequency': {freq!r}}}, not "
            f"a flattened string; got {cfg.get('Schedule')!r}"
        )
        assert cfg.get("IncludedObjectVersions") == versions, (
            f"{cfg_id}'s IncludedObjectVersions must round-trip as {versions!r}; got "
            f"{cfg.get('IncludedObjectVersions')!r}"
        )
        fmt = cfg["Destination"]["S3BucketDestination"].get("Format")
        assert fmt == "CSV", (
            f"{cfg_id}'s destination Format must round-trip as 'CSV'; got {fmt!r}"
        )


def _configs_by_id(s3, bucket: str) -> dict[str, dict]:
    """Every inventory configuration keyed by Id, following ContinuationToken (100 per page)."""
    out: dict[str, dict] = {}
    token = None
    while True:
        kwargs = {"Bucket": bucket}
        if token:
            kwargs["ContinuationToken"] = token
        resp = s3.list_bucket_inventory_configurations(**kwargs)
        for cfg in resp.get("InventoryConfigurationList") or []:
            out[cfg["Id"]] = cfg
        if not resp.get("IsTruncated"):
            return out
        token = resp["NextContinuationToken"]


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
    """Delete every object VERSION and delete marker, then the bucket; a real failure still raises."""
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
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
