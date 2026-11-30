"""layer-download-signature-is-bound-to-the-object-key."""

from __future__ import annotations

import io
import re
import urllib.error
import urllib.request
import zipfile
from urllib.parse import urlparse, urlunparse

from behavioral_harness import tags

CHECK = "layer-download-signature-is-bound-to-the-object-key"
GROUP = "negative-classes"
SERVICES = ["lambda"]

_SIGNATURE_DOES_NOT_MATCH = (
    "The request signature we calculated does not match the signature you provided. "
    "Check your key and signing method."
)

_LAYER_SOURCE = 'MARKER = "layer-key-bound"\n'


@tags(
    "axis:rejection",
    "concern:negative-classes",
    "plane:data",
    "dp:endpoint",
    "cap:unclassified",
)
def run(ctx) -> None:
    """The SigV4 query signature on the Content.Location that GetLayerVersion issues covers the
    object key: the same signed query string pointed at a different key is refused with 403
    SignatureDoesNotMatch, and the issued URL serves the published layer.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_GetLayerVersion.html
    """
    lam = ctx.client("lambda")

    uploaded = _make_zip({"python/sim2real_layer.py": _LAYER_SOURCE})
    layer = ctx.unique_name("sim2real-behav-layerkey-")
    published = lam.publish_layer_version(
        LayerName=layer,
        Description="sim2real layer download signature is bound to the object key",
        Content={"ZipFile": uploaded},
        CompatibleRuntimes=["python3.12"],
    )
    version = published["Version"]
    ctx.on_cleanup(lambda: lam.delete_layer_version(LayerName=layer, VersionNumber=version))

    location = (lam.get_layer_version(LayerName=layer, VersionNumber=version)["Content"]
                .get("Location") or "")
    assert location.startswith("https://"), (
        f"GetLayerVersion must report Content.Location as an absolute https presigned URL, got "
        f"{_url_shape(location)}"
    )

    # Negative: keep the issued query string byte-for-byte but address a different object key.
    other_key = _other_object_key(location)
    assert other_key != location, (
        f"Content.Location had no path segment to mutate: {_url_shape(location)}"
    )
    refusal = _expect_refused(ctx, other_key, method="GET")
    assert refusal == (403, "SignatureDoesNotMatch", _SIGNATURE_DOES_NOT_MATCH), (
        f"the issued signature applied to a different object key returned {refusal!r}; a "
        "signature must bind its object key (expected 403 SignatureDoesNotMatch)"
    )

    # Positive control: the exact issued URL serves the published layer.
    status, served = _fetch(ctx, location, method="GET")
    assert status == 200, f"the issued Content.Location returned HTTP {status}, expected 200"
    assert _zip_member(served, "python/sim2real_layer.py") == _LAYER_SOURCE, (
        "the issued Content.Location did not serve the layer source that was published; got "
        f"{_zip_member(served, 'python/sim2real_layer.py')!r}"
    )


def _make_zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def _zip_member(archive: bytes, member: str) -> str:
    with zipfile.ZipFile(io.BytesIO(archive)) as zf:
        names = zf.namelist()
        if member not in names:
            raise AssertionError(
                f"the downloaded layer archive has no {member!r} member; namelist={names}"
            )
        return zf.read(member).decode()


def _other_object_key(url: str) -> str:
    """Replace the final path segment (the object key) with a different key, keeping the
    issued query string so only the object being addressed differs."""
    parts = urlparse(url)
    segments = parts.path.split("/")
    if not segments or not segments[-1]:
        return url
    segments[-1] = "sim2real-other-object-0000000000000000"
    return urlunparse(parts._replace(path="/".join(segments)))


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
    raise AssertionError(f"expected the other-key request to be refused, got HTTP {status}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
