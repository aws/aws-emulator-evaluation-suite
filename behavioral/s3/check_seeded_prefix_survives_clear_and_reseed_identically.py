"""seeded-prefix-survives-clear-and-reseed-identically."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "seeded-prefix-survives-clear-and-reseed-identically"
GROUP = "environment-fidelity"
SERVICES = ["s3"]

#: The exact content matters: the aggregate assertions below depend on the row count.
SEEDED = {
    "part-00000.csv": b"deal_id,merchant_id,customerbaid,status\n1,m1,c1,ACTIVE\n2,m1,c2,ARCHIVED\n",
    "part-00001.csv": b"deal_id,merchant_id,customerbaid,status\n3,m2,c1,ACTIVE\n",
    "part-00002.csv": b"deal_id,merchant_id,customerbaid,status\n4,m3,c3,ACTIVE\n5,m3,c3,ACTIVE\n",
}
PREFIX = "deals/"
TAGS = {"Environment": "production", "ReportType": "analysis"}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Seeding a prefix is idempotent: a bulk delete that clears it, followed by re-seeding, must
    reproduce the identical key set, server-computed ETags, object tags and derived row aggregate —
    the invariant every later read of the prefix depends on.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)

    first = _seed(s3, bucket)
    assert len(first["keys"]) == len(SEEDED), (
        f"the first seeding produced {sorted(first['keys'])!r}; expected {len(SEEDED)} objects"
    )
    assert first["total_rows"] == 5, (
        f"the seeded fixture holds {first['total_rows']!r} data rows, expected 5 — the aggregate "
        f"assertions below depend on that count"
    )
    assert first["active_rows"] == 4, (
        f"the seeded fixture holds {first['active_rows']!r} ACTIVE rows, expected 4"
    )

    # Clear, exactly as pre_invoke does: a bulk delete of everything under the prefix.
    victims = [{"Key": k} for k in sorted(first["keys"])]
    deleted = s3.delete_objects(Bucket=bucket, Delete={"Objects": victims})
    assert sorted(o["Key"] for o in deleted.get("Deleted") or []) == sorted(first["keys"]), (
        f"the bulk delete reported {sorted(o['Key'] for o in deleted.get('Deleted') or [])!r}, "
        f"expected every seeded key {sorted(first['keys'])!r}"
    )
    assert deleted.get("Errors", []) == [], (
        f"the bulk delete reported per-key errors: {deleted.get('Errors')!r}"
    )
    # The clear must be observable in a LISTING, not merely acknowledged. This is the tombstone
    # failure mode: poll to the expected count rather than trusting the first read.
    cleared = _poll_until(lambda: _list_keys(s3, bucket, PREFIX), lambda ks: ks == set(),
                          timeout_s=60.0, interval_s=1.0,
                          description=f"{PREFIX!r} listing back to empty after the bulk delete")
    assert cleared == set(), (
        f"after the clear {PREFIX!r} still lists {sorted(cleared)!r} — a delete that leaves keys "
        f"visible makes the re-seed double the state"
    )

    second = _seed(s3, bucket)

    # 1. same cardinality and same key set — no duplicates, no survivors from the first round.
    assert second["keys"] == first["keys"], (
        f"the re-seeded key set is {sorted(second['keys'])!r}, expected {sorted(first['keys'])!r}"
    )
    # 2. same bytes, as judged by the server's own ETag for each object.
    assert second["etags"] == first["etags"], (
        f"the re-seeded ETags differ from the first seeding: "
        f"{ {k: (first['etags'][k], second['etags'].get(k)) for k in first['etags'] if second['etags'].get(k) != first['etags'][k]}!r }"
    )
    # 3. same object tags — the tagging is part of the seeded state, and a re-PUT must carry it.
    assert second["tags"] == first["tags"], (
        f"the re-seeded object tags differ: {second['tags']!r} vs {first['tags']!r}"
    )
    for key, tags in sorted(second["tags"].items()):
        assert tags == TAGS, (
            f"{key!r} carries tags {tags!r}, expected {TAGS!r}"
        )
    # 4. and the derived aggregate — the thing every downstream assertion is made against — is
    #    identical, which is the claim that makes a re-run of the scenario mean anything.
    assert (second["total_rows"], second["active_rows"]) == (first["total_rows"],
                                                             first["active_rows"]), (
        f"the aggregate over the re-seeded objects is total={second['total_rows']!r} "
        f"active={second['active_rows']!r}; the first seeding gave total={first['total_rows']!r} "
        f"active={first['active_rows']!r}"
    )


def _seed(s3, bucket: str) -> dict:
    """PUT the fixture, then read the resulting state back through the API. -> the state."""
    etags = {}
    for name, body in sorted(SEEDED.items()):
        key = PREFIX + name
        etags[key] = s3.put_object(
            Bucket=bucket, Key=key, Body=body, ContentType="text/csv",
            Tagging="&".join(f"{k}={v}" for k, v in sorted(TAGS.items())),
        )["ETag"]

    keys = _poll_until(lambda: _list_keys(s3, bucket, PREFIX),
                       lambda ks: len(ks) == len(SEEDED), timeout_s=60.0, interval_s=1.0,
                       description=f"{len(SEEDED)} objects under {PREFIX!r}")
    tags = {}
    total = 0
    active = 0
    for key in sorted(keys):
        tags[key] = {t["Key"]: t["Value"]
                     for t in s3.get_object_tagging(Bucket=bucket, Key=key).get("TagSet") or []}
        text = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()
        rows = [ln for ln in text.splitlines()[1:] if ln.strip()]
        total += len(rows)
        active += sum(1 for ln in rows if ln.rsplit(",", 1)[-1] == "ACTIVE")
    return {"keys": keys, "etags": etags, "tags": tags,
            "total_rows": total, "active_rows": active}


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _list_keys(s3, bucket: str, prefix: str) -> set:
    keys = set()
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys |= {o["Key"] for o in page.get("Contents") or []}
    return keys


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-scn-seed-")
    kwargs = {"Bucket": name}
    # us-east-1 is the one region whose CreateBucket omits the LocationConstraint; every other
    # region requires one naming itself. This is the documented API quirk, not a region pin.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in TAGS.items()]})

    def _drop_bucket() -> None:
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
                stale = ([{"Key": v["Key"], "VersionId": v["VersionId"]}
                          for v in page.get("Versions") or []]
                         + [{"Key": m["Key"], "VersionId": m["VersionId"]}
                            for m in page.get("DeleteMarkers") or []])
                if stale:
                    s3.delete_objects(Bucket=name, Delete={"Objects": stale})
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop_bucket)
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
