"""layer-cli-latest-version-location-query-downloads-the-newest-archive."""

from __future__ import annotations

import base64
import hashlib
import io
import subprocess
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "layer-cli-latest-version-location-query-downloads-the-newest-archive"
GROUP = "layer-content-from-s3"
SERVICES = ["lambda", "s3"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """The AWS CLI's `list-layer-versions --query "LayerVersions[0].Version"` must print the
    newest of two published versions, and `get-layer-version --query "Content.Location"` for that
    version must print a URL that downloads that version's exact archive, not the older one's.
    """
    require_tools("aws")
    lam = ctx.client("lambda")
    s3, bucket = _bucket(ctx)
    older = _zip({"python/gen.py": "GEN = 1\n"})
    newer = _zip({"python/gen.py": "GEN = 2  # newer\n"})
    name = _layer_name(ctx)
    for body in (older, newer):
        s3.put_object(Bucket=bucket, Key="layer.zip", Body=body)
        lam.publish_layer_version(LayerName=name, Content={"S3Bucket": bucket, "S3Key": "layer.zip"})

    latest = _aws(ctx, "lambda", "list-layer-versions", "--layer-name", name,
                  "--query", "LayerVersions[0].Version", "--output", "text")
    assert latest == "2", f"LayerVersions[0].Version must be the newest version '2'; the CLI printed {latest!r}"

    location = _aws(ctx, "lambda", "get-layer-version", "--layer-name", name,
                    "--version-number", latest, "--query", "Content.Location", "--output", "text")
    assert location.startswith("https://"), "the CLI must print Content.Location as an https URL"
    body = _fetch(ctx, location)
    assert _b64_sha256(body) == _b64_sha256(newer), (
        f"the Location of the newest version must download the newer archive "
        f"({_b64_sha256(newer)!r}); it downloaded {len(body)} bytes with digest {_b64_sha256(body)!r} "
        f"(the older archive's digest is {_b64_sha256(older)!r})"
    )


def _aws(ctx, *argv):
    """Run the aws CLI against the check's target and return stripped stdout; fail on a non-zero exit."""
    proc = subprocess.run(["aws", *argv, "--region", ctx.region], env=ctx.subprocess_env(),
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, f"aws {argv[0]} {argv[1]} exited {proc.returncode}: {proc.stderr[-400:]!r}"
    return proc.stdout.strip()


# ===== helpers (self-contained) =====


def _zip(files):
    """A deterministic-enough deflated zip of {name: text}, built in-process (no asset bucket)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


def _b64_sha256(data):
    """Lambda's CodeSha256 spelling: base64 of the raw SHA-256 digest, not hex."""
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


_ABSENT_CODES = ("NotFound", "NoSuchEntity", "NoSuchBucket", "ResourceNotFoundException")


def _swallow(fn, what):
    """Run one teardown step: an already-absent resource is done, any other failure raises."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if any(code == a or code.endswith(a) for a in _ABSENT_CODES):
            return
        raise RuntimeError(f"teardown of {what} failed: {exc}") from exc


def _bucket(ctx, *, region=None, versioned=False):
    """Create a uniquely named bucket in *region* (default ctx.region), register its emptying delete."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    name = ctx.unique_name("sim2real-scn-lyr-")
    # us-east-1 is the one region where CreateBucket rejects an explicit LocationConstraint.
    kwargs = {} if region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": region}}
    s3.create_bucket(Bucket=name, **kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    if versioned:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return s3, name


def _drop_bucket(s3, name):
    """Delete every object version and delete marker, then the bucket."""
    def _do():
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=name, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=name)
    _swallow(_do, f"bucket {name}")


def _layer_name(ctx):
    """A unique layer name whose every version is deleted at cleanup.

    Registered before the first publish, so a publish that succeeds and a later assertion that fails
    still leave nothing behind. Lists versions afresh at cleanup time: the check may have published
    or deleted versions since.
    """
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-scn-lyr-")

    def _drop():
        for page in lam.get_paginator("list_layer_versions").paginate(LayerName=name):
            for lv in page.get("LayerVersions") or []:
                _swallow(lambda v=lv["Version"]: lam.delete_layer_version(
                    LayerName=name, VersionNumber=v), f"layer {name}:{lv['Version']}")

    ctx.on_cleanup(lambda: _swallow(_drop, f"layer {name}"))
    return name


def _fetch(ctx, url):
    """GET a presigned URL the API returned and return the body bytes. The URL is never printed:
    it carries a session token in its query string."""
    _url, _route = ctx.endpoint_route(url)
    req = urllib.request.Request(_url, headers=_route)
    with urllib.request.urlopen(req, timeout=60, context=_ssl_context(ctx.http_verify)) as resp:  # noqa: S310 - URL from the API's answer
        return resp.read()


def _ssl_context(verify):
    """An SSLContext honouring ``ctx.http_verify``: True, False, or a CA bundle path."""
    import ssl

    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
