"""analyze-document-deleted-s3-version-rejected."""
from __future__ import annotations

import importlib.util
import io
import re

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "analyze-document-deleted-s3-version-rejected"
GROUP = "document-source"
SERVICES = ["textract"]

_KEY = "forms/intake.png"
_VERSION_ID = re.compile(r"[A-Za-z0-9._-]{1,1024}")


def _render(label: str) -> bytes:
    from PIL import Image, ImageDraw
    img = Image.new("L", (20 + 7 * len(label), 26), 255)
    ImageDraw.Draw(img).text((10, 7), label, fill=0)
    img = img.resize((img.width * 9, img.height * 9), Image.NEAREST)
    out = io.BytesIO()
    img.save(out, format="PNG")
    return out.getvalue()


def _rejected(fn):
    """The (code, message) pair ``fn`` is refused with; it raises if ``fn`` succeeds."""
    try:
        resp = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the request was accepted: {resp!r}")


def _texts(resp) -> set[str]:
    return {blk["Text"] for blk in resp["Blocks"] if blk["BlockType"] == "WORD"}


def _purge_versioned(s3, bucket: str) -> None:
    """Delete every version and delete marker, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """AnalyzeDocument reads the S3 object version it names, not the current one, and naming a
    version that was permanently deleted is refused with InvalidS3ObjectException.
    """
    missing = [m for m in ("PIL",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    s3 = ctx.client("s3")
    tx = ctx.client("textract")
    bucket = ctx.unique_name("sim2real-ad-ver-")
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    create_bucket = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_bucket["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_bucket)
    ctx.on_cleanup(lambda: _purge_versioned(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    first = s3.put_object(Bucket=bucket, Key=_KEY, Body=_render("WALNUT"))["VersionId"]
    assert first != "null" and _VERSION_ID.fullmatch(first), (
        f"a write to a versioned bucket returned version id of shape {len(first)} chars, null={first == 'null'}"
    )
    second = s3.put_object(Bucket=bucket, Key=_KEY, Body=_render("BIRCH"))["VersionId"]
    assert second != "null" and _VERSION_ID.fullmatch(second), (
        f"a second write returned version id of shape {len(second)} chars, null={second == 'null'}"
    )
    assert first != second, f"two writes produced one version id ({first == second!r})"

    def analyze(version=None):
        obj = {"Bucket": bucket, "Name": _KEY}
        if version:
            obj["Version"] = version
        return tx.analyze_document(Document={"S3Object": obj}, FeatureTypes=["TABLES"])

    current = _texts(analyze())
    assert "BIRCH" in current and "WALNUT" not in current, f"current version read as {current!r}"
    old = _texts(analyze(first))
    assert "WALNUT" in old and "BIRCH" not in old, f"the first version read as {old!r}"

    s3.delete_object(Bucket=bucket, Key=_KEY, VersionId=first)
    kept = [
        v["VersionId"]
        for v in s3.list_object_versions(Bucket=bucket, Prefix=_KEY).get("Versions", [])
    ]
    assert kept == [second], f"after deleting the first version {len(kept)} version(s) remain"

    got = _rejected(lambda: analyze(first))
    expected = (
        "InvalidS3ObjectException",
        "Unable to get object metadata from S3. Check object key, region and/or access permissions.",
    )
    assert got == expected, f"a deleted version answered {got!r}, expected {expected!r}"

    pinned = _texts(analyze(second))
    assert "BIRCH" in pinned, f"the surviving version, named explicitly, read as {pinned!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
