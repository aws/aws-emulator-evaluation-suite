"""layer-location-downloads-the-published-archive."""

from __future__ import annotations

import base64
import hashlib
import io
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-location-downloads-the-published-archive"
GROUP = "layer-content-from-s3"
SERVICES = ["lambda", "s3"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """GetLayerVersion's Content.Location must be an https URL that downloads the exact bytes
    published for a ZipFile layer, with the CodeSha256, CodeSize and zip member list it reports.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_GetLayerVersion.html
    """
    lam = ctx.client("lambda")
    members = {"python/one.py": "A = 1\n", "python/two.py": "B = 2\n"}
    archive = _zip(members)
    name = _layer_name(ctx)
    lam.publish_layer_version(LayerName=name, Content={"ZipFile": archive})

    got = lam.get_layer_version(LayerName=name, VersionNumber=1)
    content = got["Content"]
    assert content["Location"].startswith("https://"), (
        "Content.Location must be an https URL; it does not start with 'https://'"
    )
    body = _fetch(ctx, content["Location"])
    assert len(body) == content["CodeSize"] == len(archive), (
        f"the download, CodeSize and the uploaded archive must agree on length; got download="
        f"{len(body)}, CodeSize={content['CodeSize']!r}, uploaded={len(archive)}"
    )
    assert _b64_sha256(body) == content["CodeSha256"] == _b64_sha256(archive), (
        f"the download's digest must equal CodeSha256 and the uploaded archive's digest; got "
        f"download={_b64_sha256(body)!r}, CodeSha256={content['CodeSha256']!r}"
    )
    names = sorted(zipfile.ZipFile(io.BytesIO(body)).namelist())
    assert names == sorted(members), f"the downloaded zip must hold {sorted(members)!r}; it holds {names!r}"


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


def _layer_name(ctx):
    """A unique layer name whose every version is deleted at cleanup.

    Registered before the first publish, so a publish that succeeds and a later assertion that fails
    still leave nothing behind. Lists versions afresh at cleanup time: the check may have published
    or deleted versions since. A failed delete raises rather than being swallowed.
    """
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-scn-lyr-")

    def _drop():
        for page in lam.get_paginator("list_layer_versions").paginate(LayerName=name):
            for lv in page.get("LayerVersions") or []:
                try:
                    lam.delete_layer_version(LayerName=name, VersionNumber=lv["Version"])
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise

    ctx.on_cleanup(_drop)
    return name


def _fetch(ctx, url):
    """GET a presigned URL the API itself returned and return the body bytes.

    Raw HTTP on purpose: the claim is that the Location Lambda hands back is a working download of the
    layer archive, and only fetching it can show that. The URL is never printed or quoted — it carries
    a session token in its query string.
    """
    target, route = ctx.endpoint_route(url)
    req = urllib.request.Request(target, method="GET", headers=route)
    with urllib.request.urlopen(req, timeout=60, context=_ssl_context(ctx.http_verify)) as resp:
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
