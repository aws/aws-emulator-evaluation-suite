"""s3-website-hosting-cli-exit-status-separates-configured-from-unconfigured."""

from __future__ import annotations

import json
import subprocess

from behavioral_harness import tags
from fidelity_tests_runner import require_tools


CHECK = "s3-website-hosting-cli-exit-status-separates-configured-from-unconfigured"
GROUP = "website-config-source-selection"
SERVICES = ["s3"]

_NO_WEBSITE_MESSAGE = "The specified bucket does not have a website configuration"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """`aws s3api get-bucket-website` exits 0 with the document for a configured bucket, and exits
    254 with stderr naming the exact NoSuchWebsiteConfiguration message for an unconfigured one.
    """
    require_tools("aws")
    s3 = ctx.client("s3")
    site = _new_bucket(ctx, s3, "sim2real-scn-web-site-")
    plain = _new_bucket(ctx, s3, "sim2real-scn-web-plain-")
    s3.put_bucket_website(Bucket=site, WebsiteConfiguration={"IndexDocument": {"Suffix": "index.html"}})

    def cli(bucket):
        return subprocess.run(
            ["aws", "s3api", "get-bucket-website", "--bucket", bucket, "--region", ctx.region,
             "--output", "json"],
            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)

    ok = cli(site)
    assert ok.returncode == 0, f"get-bucket-website on {site!r} must exit 0; rc={ok.returncode} stderr={ok.stderr[-400:]!r}"
    doc = json.loads(ok.stdout)
    assert doc == {"IndexDocument": {"Suffix": "index.html"}}, (
        f"the CLI must print exactly the stored document; printed {doc!r}"
    )

    no = cli(plain)
    assert no.returncode == 254, (
        f"get-bucket-website on unconfigured {plain!r} must exit 254 (a service error); "
        f"rc={no.returncode} stderr={no.stderr[-400:]!r}"
    )
    expected_stderr = (
        "\naws: [ERROR]: An error occurred (NoSuchWebsiteConfiguration) when calling the "
        f"GetBucketWebsite operation: {_NO_WEBSITE_MESSAGE}\n"
    )
    assert no.stderr == expected_stderr, (
        f"the CLI's stderr must name the exact service error; got {no.stderr[-400:]!r}"
    )
    assert no.stdout.strip() == "", f"a refused read must print nothing on stdout; got {no.stdout[-200:]!r}"


def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a tagged bucket in the account's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket,
        Tagging={"TagSet": [{"Key": "sim2real:managed", "Value": "true"},
                             {"Key": "sim2real:check", "Value": CHECK}]},
    )
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket. TEARDOWN ONLY."""
    s3 = ctx.client("s3")
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchKey"):
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
