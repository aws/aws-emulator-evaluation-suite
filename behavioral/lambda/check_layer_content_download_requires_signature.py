"""layer-content-download-requires-signature."""

from __future__ import annotations

import base64
import hashlib
import io
import re
import urllib.error
import urllib.request
import zipfile
from urllib.parse import urlparse, urlunparse

from behavioral_harness import tags

CHECK = "layer-content-download-requires-signature"
GROUP = "negative-classes"
SERVICES = ["lambda"]

_MISSING_QUERY_AUTH = (
    "Query-string authentication version 4 requires the X-Amz-Algorithm, X-Amz-Credential, "
    "X-Amz-Signature, X-Amz-Date, X-Amz-SignedHeaders, and X-Amz-Expires parameters."
)

_LAYER_SOURCE = 'MARKER = "layer-content"\n'


@tags(
    "axis:rejection",
    "concern:negative-classes",
    "plane:data",
    "dp:endpoint",
    "cap:unclassified",
)
def run(ctx) -> None:
    """The presigned URL GetLayerVersion returns as Content.Location refuses a GET from which the
    SigV4 signature has been removed, and serves the published layer archive byte-for-byte when the
    request is left intact.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_LayerVersionContentOutput.html
    """
    lam = ctx.client("lambda")

    uploaded = _make_zip({"python/sim2real_layer.py": _LAYER_SOURCE})
    layer = ctx.unique_name("sim2real-behav-layerdl-neg-")
    published = lam.publish_layer_version(
        LayerName=layer,
        Description="sim2real negative-auth layer download",
        Content={"ZipFile": uploaded},
        CompatibleRuntimes=["python3.12"],
    )
    version = published["Version"]
    ctx.on_cleanup(lambda: lam.delete_layer_version(LayerName=layer, VersionNumber=version))

    got = lam.get_layer_version(LayerName=layer, VersionNumber=version)
    content = got["Content"]
    location = content.get("Location") or ""
    reported = content.get("CodeSha256")
    assert reported, (
        f"GetLayerVersion must report Content.CodeSha256 (Content keys: {sorted(content)})"
    )
    assert location.startswith("https://"), (
        f"GetLayerVersion must report Content.Location as an absolute https presigned URL, got "
        f"{_url_shape(location)} (Content keys: {sorted(content)})"
    )

    # Negative: remove the X-Amz-Signature query parameter entirely (unsigned) and dial via ctx.
    unsigned = _strip_query_signature(location)
    assert unsigned != location, (
        "Content.Location carried no X-Amz-Signature query parameter to strip; the presign shape "
        f"is not the expected SigV4 query form: {_url_shape(location)}"
    )
    refusal = _expect_refused(ctx, unsigned, method="GET")
    assert refusal == (400, "AuthorizationQueryParametersError", _MISSING_QUERY_AUTH), (
        f"a GET of Content.Location with the signature stripped returned {refusal!r}; a presign "
        "missing X-Amz-Signature must be refused with 400 AuthorizationQueryParametersError"
    )

    # Positive control: the intact URL serves 200 and the exact bytes that were published.
    status, served = _fetch(ctx, location, method="GET")
    assert status == 200, f"the intact Content.Location returned HTTP {status}, expected 200"
    assert served == uploaded, (
        f"the intact Content.Location served {len(served)} bytes hashing to "
        f"{_b64_sha256(served)!r}, not the {len(uploaded)}-byte layer archive published (hash "
        f"{_b64_sha256(uploaded)!r})"
    )
    assert _zip_member(served, "python/sim2real_layer.py") == _LAYER_SOURCE, (
        "the intact Content.Location did not serve the layer source that was published; got "
        f"{_zip_member(served, 'python/sim2real_layer.py')!r}"
    )
    assert _b64_sha256(served) == reported, (
        f"the archive served by Content.Location hashes to {_b64_sha256(served)!r} but "
        f"GetLayerVersion reported CodeSha256 {reported!r}"
    )


def _make_zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def _b64_sha256(payload: bytes) -> str:
    return base64.b64encode(hashlib.sha256(payload).digest()).decode()


def _zip_member(archive: bytes, member: str) -> str:
    with zipfile.ZipFile(io.BytesIO(archive)) as zf:
        names = zf.namelist()
        if member not in names:
            raise AssertionError(
                f"the downloaded layer archive has no {member!r} member; namelist={names}"
            )
        return zf.read(member).decode()


def _strip_query_signature(url: str) -> str:
    """Return the URL with its X-Amz-Signature query parameter removed, leaving it unsigned."""
    parts = urlparse(url)
    fields = [f for f in parts.query.split("&") if not f.startswith("X-Amz-Signature=")]
    return urlunparse(parts._replace(query="&".join(fields)))


def _url_shape(url: str) -> str:
    """A presigned URL for a failure message: scheme, host and query parameter names only, never
    the signature, credential or object key."""
    parts = urlparse(url)
    names = sorted({f.split("=", 1)[0] for f in parts.query.split("&") if f})
    return f"{parts.scheme}://{parts.netloc} (query params: {names})"


def _ssl_context(verify):
    import ssl

    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _fetch(
    ctx, url: str, *, method: str = "GET", headers=None, body=None, timeout_s: float = 60.0
):
    target, route = ctx.endpoint_route(url)
    merged = dict(route)
    if headers:
        merged.update(headers)
    req = urllib.request.Request(target, method=method, headers=merged, data=body)
    _ctxt = _ssl_context(ctx.http_verify)
    with urllib.request.urlopen(req, timeout=timeout_s, context=_ctxt) as resp:
        return resp.status, resp.read()


def _expect_refused(ctx, url: str, *, method: str = "GET", headers=None, body=None):
    """Dial the URL and return (HTTP status, S3 error <Code>, <Message>). A 2xx raises."""
    try:
        status, _ = _fetch(ctx, url, method=method, headers=headers, body=body)
    except urllib.error.HTTPError as exc:
        body_xml = exc.read() or b""
        code = re.search(rb"<Code>([^<]*)</Code>", body_xml)
        message = re.search(rb"<Message>([^<]*)</Message>", body_xml)
        return (exc.code, code.group(1).decode() if code else None,
                message.group(1).decode() if message else None)
    raise AssertionError(f"expected the unsigned/forged request to be refused, got HTTP {status}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
