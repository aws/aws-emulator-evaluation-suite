"""seeded-graph-csvs-round-trip-byte-exact."""

from __future__ import annotations

import csv
import hashlib
import io


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "seeded-graph-csvs-round-trip-byte-exact"
GROUP = "data-plane"
SERVICES = ['ec2', 'lambda', 's3']


_XSVC_PREFIX = "sim2real-xsvc-"


def _tags_kv():
    return [{"Key": "sim2real", "Value": CHECK},
            {"Key": "sim2real:managed", "Value": "true"}]


def _xname(ctx, kind):
    """A unique resource name: sim2real-xsvc-<kind>-<uuid>."""
    return ctx.unique_name(f"{_XSVC_PREFIX}{kind}-")


def _create_bucket(ctx, kind="bucket"):
    """A tagged bucket, with its teardown registered up front."""
    s3 = ctx.client("s3")
    name = _xname(ctx, kind)
    kwargs = {"Bucket": name}
    # Region literal: CreateBucket rejects a us-east-1 LocationConstraint, so that region forks.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": _tags_kv()})
    return name


def _empty_and_delete_bucket(ctx, bucket):
    """Empty then delete. NoSuchBucket is not a failure — the bucket may already be gone."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _list_keys(ctx, bucket, prefix=""):
    """Paginated: do not assume the listing fits on one page."""
    keys = []
    pages = ctx.client("s3").get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix)
    for page in pages:
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


@tags("axis:happy-path", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetObject returns the bytes PutObject stored: the ETag, HeadObject metadata and the parsed
    vertex/edge counts all derive from those returned bytes, not a frozen literal, so a re-encoded
    newline or a dropped CSV header changes the row count a bulk loader would see.
    """
    s3 = ctx.client("s3")
    bucket = _create_bucket(ctx, "npt-loader")

    # The byte content matters: every assertion below derives from what comes back, not this literal.
    seed = {
        "graph/vertices.csv": (
            "~id,~label,name:String\n"
            "v1,user,alice\n"
            "v2,user,bob\n"
            "v3,user,carol\n"
            "v4,user,diana\n"
            "v5,user,eve\n"
        ),
        "graph/edges.csv": (
            "~id,~from,~to,~label\n"
            "e1,v1,v2,knows\n"
            "e2,v1,v3,knows\n"
            "e3,v2,v4,knows\n"
            "e4,v3,v4,knows\n"
            "e5,v4,v5,knows\n"
            "e6,v2,v3,knows\n"
        ),
    }
    put_etags = {}
    for key, body in seed.items():
        put_etags[key] = s3.put_object(Bucket=bucket, Key=key, Body=body.encode())["ETag"]
        # Target-observed: for a single-part PUT into an SSE-S3 bucket the ETag is the MD5 of the
        # bytes the target stored, quoted. A stub that echoes the body back cannot know it unless it
        # hashes what it received.
        want_etag = f'"{hashlib.md5(body.encode()).hexdigest()}"'
        assert put_etags[key] == want_etag, (
            f"PutObject {key} answered ETag {put_etags[key]!r}; the MD5 of the {len(body.encode())} "
            f"seeded bytes is {want_etag}"
        )

    listed = _list_keys(ctx, bucket, prefix="graph/")
    assert listed == sorted(seed), (
        f"the loader source prefix lists {listed!r} after seeding, expected {sorted(seed)!r}"
    )

    for key, body in seed.items():
        head = s3.head_object(Bucket=bucket, Key=key)
        assert head["ContentLength"] == len(body.encode()), (
            f"{key} reports ContentLength {head['ContentLength']} but the seeded body is "
            f"{len(body.encode())} bytes"
        )
        assert head["ETag"] == put_etags[key], (
            f"HeadObject {key} reports ETag {head['ETag']!r}, PutObject answered {put_etags[key]!r}"
        )
        got = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert got == body.encode(), (
            f"{key} round-tripped as {got!r}, not the seeded bytes {body.encode()!r} — the bulk "
            f"loader parses these bytes and a re-encoded newline changes the row count"
        )

    # The derivation, recomputed from the bytes that came BACK, not from the literal above.
    vertices = list(csv.reader(io.StringIO(
        s3.get_object(Bucket=bucket, Key="graph/vertices.csv")["Body"].read().decode())))
    edges = list(csv.reader(io.StringIO(
        s3.get_object(Bucket=bucket, Key="graph/edges.csv")["Body"].read().decode())))
    assert vertices[0] == ["~id", "~label", "name:String"], (
        f"the vertices header reads {vertices[0]!r}; Neptune's CSV load format requires the ~id / "
        f"~label system columns and a typed property column"
    )
    assert edges[0] == ["~id", "~from", "~to", "~label"], (
        f"the edges header reads {edges[0]!r}; Neptune requires ~from and ~to"
    )
    data_vertices = [r for r in vertices[1:] if r]
    data_edges = [r for r in edges[1:] if r]
    assert len(data_vertices) == 5, (
        f"the returned vertices.csv decodes to {len(data_vertices)} data row(s), not the 5 the "
        f"seeded bytes define: {data_vertices!r}"
    )
    assert len(data_edges) == 6, (
        f"the returned edges.csv decodes to {len(data_edges)} data row(s), not the 6 the seeded "
        f"bytes define: {data_edges!r}"
    )
    assert sorted(r[2] for r in data_vertices) == ["alice", "bob", "carol", "diana", "eve"], (
        f"the returned vertex rows name {sorted(r[2] for r in data_vertices)!r}, not the five "
        f"users the seeded bytes define"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
