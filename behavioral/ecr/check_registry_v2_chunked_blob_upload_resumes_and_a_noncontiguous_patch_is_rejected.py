"""registry-v2-chunked-blob-upload-resumes-and-a-noncontiguous-patch-is-rejected."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

# _http does NOT follow redirects (ECR 307s a blob GET to presigned S3 and urllib would forward the
# Authorization header, which S3 rejects) and can carry a PATCH body.
#
# Every status, header value and error message asserted below is what ECR answers; several
# contradict the OCI Distribution spec and are noted inline.

# ECR refuses to finalise an upload whose non-final parts are smaller than this: PUT ?digest=
# answers 400 BLOB_UPLOAD_INVALID "All layer parts except the last part should be at least 5MB".
# So the happy path sends a first chunk of at least this size; a 3 KiB three-chunk upload fails.
_MIN_PART = 5 * 1024 * 1024


def _delete_repo_verified(ecr, name, timeout_s=60):
    """force=True is required: a repository holding layers refuses a plain delete. ctx.on_cleanup
    swallows exceptions, so print before raising -- otherwise a failed delete leaks in silence."""
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code")
        if code == "RepositoryNotFoundException":
            return
        print(f"LEAK: delete_repository({name}, force=True) failed with {code!r}")
        raise AssertionError(f"could not delete repository {name}: {code!r}") from exc
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            ecr.describe_repositories(repositoryNames=[name])
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "RepositoryNotFoundException":
                return
        time.sleep(1.0)
    print(f"LEAK: repository {name} still present {timeout_s}s after force delete")
    raise AssertionError(f"repository {name} still present {timeout_s}s after force delete")


def _gzip_tar(payload):
    """A real OCI/docker rootfs layer: gzip(tar) built with stdlib only, deterministic bytes."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        info = tarfile.TarInfo(name="f.bin")
        info.size = len(payload)
        info.mtime = 0
        info.mode = 0o644
        tar.addfile(info, io.BytesIO(payload))
    uncompressed = raw.getvalue()
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        gz.write(uncompressed)
    return buf.getvalue(), uncompressed


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _http(method, url, headers=None, data=None, timeout=120):
    """Raw HTTP; returns (status, lowercased-headers, body). 3xx/4xx/5xx are returned, not raised.

    Never set Content-Length by hand here: urllib derives it from `data`, and a hand-written
    value larger than the body makes ECR block waiting for bytes that never come, which reads as
    a hang rather than as a bad request."""
    req = urllib.request.Request(url, method=method, data=data)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        body = exc.read() if hasattr(exc, "read") else b""
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, body


def _basic_auth(ecr):
    """GetAuthorizationToken's authorizationToken is already base64('AWS:<password>'), so it is
    the HTTP Basic credential verbatim."""
    data = ecr.get_authorization_token()["authorizationData"][0]
    return {"Authorization": f"Basic {data['authorizationToken']}"}, data["proxyEndpoint"].rstrip("/")


def _on_target(ctx, location):
    """An absolute Location the registry returned, reached on the target; an absent or
    origin-relative one stays as returned."""
    return ctx.endpoint_url(location) if location and not location.startswith("/") else location


def _oci_error_code(body):
    """The OCI error envelope: {"errors":[{"code": ..., "message": ...}]}."""
    doc = json.loads(body.decode("utf-8"))
    return doc["errors"][0]["code"], doc["errors"][0]["message"]


CHECK = "registry-v2-chunked-blob-upload-resumes-and-a-noncontiguous-patch-is-rejected"
GROUP = 'rejected'
SERVICES = ['ecr']


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A chunked registry v2 upload reports its server-side offset after each PATCH and lands the
    exact blob; a non-contiguous PATCH is refused 416, an undersized non-final part and a
    mismatched finalising digest 400, each BLOB_UPLOAD_INVALID with the exact message.
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-behav-ecr-chunk-")
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _delete_repo_verified(ecr, repo))

    auth, base = _basic_auth(ecr)
    base = ctx.endpoint_url(base)
    # shake_256 gives a deterministic, incompressible payload of an exact length, so the chunk
    # arithmetic below is fixed rather than dependent on how well gzip happened to do.
    layer, raw_tar = _gzip_tar(hashlib.shake_256(b"sim2real-c5-chunk-seed").digest(_MIN_PART + 4096))
    digest = "sha256:" + hashlib.sha256(layer).hexdigest()
    assert len(layer) > _MIN_PART, (
        f"layer is {len(layer)} bytes, which cannot exercise a >=5MiB first chunk"
    )
    tail = len(layer) - _MIN_PART

    def _start():
        status, headers, body = _http("POST", f"{base}/v2/{repo}/blobs/uploads/", auth)
        assert status == 202, f"POST blobs/uploads/ returned {status} {body[:200]!r}, expected 202"
        return status, headers, _on_target(ctx, headers["location"])

    def _patch(url, offset, chunk):
        headers = dict(auth)
        headers["Content-Type"] = "application/octet-stream"
        # The bare `start-end` form of the OCI spec, NOT the `bytes=` prefix ECR uses on the
        # RESPONSE. Measured: this is what ECR accepts on the request.
        headers["Content-Range"] = f"{offset}-{offset + len(chunk) - 1}"
        return _http("PATCH", url, headers, chunk)

    # ---------- session 1: a real two-chunk push that completes ----------
    status, open_headers, session = _start()
    assert open_headers["location"].startswith(f"{base}/v2/{repo}/blobs/uploads/"), (
        f"session Location was {open_headers['location']!r}, "
        f"expected it under {base}/v2/{repo}/blobs/uploads/"
    )
    # ECR advertises its maximum part size on the opening session, not the current offset.
    assert open_headers.get("range") == "bytes=0-10485760", (
        f"POST advertised range {open_headers.get('range')!r}, expected 'bytes=0-10485760'"
    )

    status, headers, body = _patch(session, 0, layer[:_MIN_PART])
    # 201, not the 202 the OCI Distribution spec prescribes for an in-progress PATCH.
    assert status == 201, f"first PATCH returned {status} {body[:200]!r}, expected 201"
    assert headers.get("range") == f"0-{_MIN_PART - 1}", (
        f"after a {_MIN_PART}-byte PATCH the server reported range {headers.get('range')!r}, "
        f"expected '0-{_MIN_PART - 1}'"
    )
    upload_uuid = headers.get("docker-upload-uuid")
    assert upload_uuid and upload_uuid in session, (
        f"PATCH reported docker-upload-uuid {upload_uuid!r}, which is not the uuid in the "
        f"session URL {session!r}"
    )
    session = _on_target(ctx, headers.get("location")) or session

    status, headers, body = _patch(session, _MIN_PART, layer[_MIN_PART:])
    assert status == 201, f"second PATCH returned {status} {body[:200]!r}, expected 201"
    # The offset ACCUMULATED: the server, not the client, is counting.
    assert headers.get("range") == f"0-{len(layer) - 1}", (
        f"after a second PATCH of {tail} bytes the server reported range "
        f"{headers.get('range')!r}, expected '0-{len(layer) - 1}'"
    )
    session = _on_target(ctx, headers.get("location")) or session

    status, headers, body = _http(
        "PUT", f"{session}?digest={urllib.parse.quote(digest)}", auth, b""
    )
    assert status == 201, f"finalising PUT returned {status} {body[:200]!r}, expected 201"
    assert headers.get("docker-content-digest") == digest, (
        f"PUT reported docker-content-digest {headers.get('docker-content-digest')!r}, "
        f"expected {digest!r}"
    )
    assert headers.get("location", "").endswith(f"/v2/{repo}/blobs/{digest}"), (
        f"PUT Location was {headers.get('location')!r}, expected it to end with "
        f"/v2/{repo}/blobs/{digest}"
    )

    # The chunks were reassembled IN ORDER, not concatenated in arrival order: the blob's own
    # sha256 and its decompressed tar bytes both have to come back exact.
    status, headers, body = _http("GET", f"{base}/v2/{repo}/blobs/{digest}", auth)
    assert status == 307, f"blob GET returned {status}, expected a 307 to presigned S3"
    s3_status, _, blob = _http("GET", ctx.endpoint_url(headers["location"]))
    assert s3_status == 200, f"presigned S3 GET returned {s3_status}, expected 200"
    assert "sha256:" + hashlib.sha256(blob).hexdigest() == digest, (
        f"reassembled blob is {len(blob)} bytes hashing to "
        f"sha256:{hashlib.sha256(blob).hexdigest()}, expected {digest}"
    )
    assert gzip.decompress(blob) == raw_tar, (
        f"reassembled blob decompresses to {len(gzip.decompress(blob))} bytes that differ from "
        f"the {len(raw_tar)}-byte tar that was uploaded"
    )
    avail = {
        entry["layerDigest"]: entry["layerAvailability"]
        for entry in ecr.batch_check_layer_availability(
            repositoryName=repo, layerDigests=[digest]
        )["layers"]
    }
    assert avail == {digest: "AVAILABLE"}, (
        f"BatchCheckLayerAvailability reported {avail!r} for the completed chunked blob, "
        f"expected {{{digest!r}: 'AVAILABLE'}}"
    )

    # Cross-surface: the blob namespace and the manifest namespace are independent. No manifest
    # was pushed, so there is no image -- an emulator that conflates the two reports one here.
    images = ecr.describe_images(repositoryName=repo).get("imageDetails", [])
    assert images == [], (
        f"DescribeImages returned {len(images)} image(s) after a blob-only push: {images!r}"
    )

    # ---------- negative 1: a non-contiguous PATCH is refused and does NOT advance ----------
    _, _, gap_session = _start()
    status, headers, body = _patch(gap_session, 0, layer[:_MIN_PART])
    assert status == 201, f"gap-arm first PATCH returned {status} {body[:200]!r}, expected 201"
    gap_session = _on_target(ctx, headers.get("location")) or gap_session
    gap_at = _MIN_PART + 512
    status, headers, body = _patch(gap_session, gap_at, layer[gap_at:gap_at + 128])
    assert status == 416, (
        f"a PATCH starting at {gap_at} on a session holding {_MIN_PART} bytes returned "
        f"{status} {body[:300]!r}, expected 416"
    )
    code, message = _oci_error_code(body)
    assert code == "BLOB_UPLOAD_INVALID", (
        f"the non-contiguous PATCH reported OCI error code {code!r}, expected "
        f"'BLOB_UPLOAD_INVALID' (note: NOT the spec's RANGE_INVALID)"
    )
    assert message == f"First byte of the layer part is {gap_at} instead of {_MIN_PART}", (
        f"the non-contiguous PATCH message was {message!r}, expected it to name both the "
        f"offered offset {gap_at} and the session's own offset {_MIN_PART}"
    )
    # Effect-absent INSIDE the session, and the positive control in one step: the immediately
    # following CONTIGUOUS patch is accepted at the offset the 416 refused to move, so the
    # server's offset really is still _MIN_PART and the 416 did not poison the session.
    status, headers, body = _patch(gap_session, _MIN_PART, layer[_MIN_PART:])
    assert status == 201, (
        f"the contiguous PATCH after the 416 returned {status} {body[:200]!r}, expected 201 -- "
        f"the refused chunk must not have poisoned the session"
    )
    assert headers.get("range") == f"0-{len(layer) - 1}", (
        f"after resuming at {_MIN_PART} the server reported range {headers.get('range')!r}, "
        f"expected '0-{len(layer) - 1}' -- the 416 advanced the offset by {gap_at - _MIN_PART} "
        f"bytes it never received"
    )
    gap_session = _on_target(ctx, headers.get("location")) or gap_session

    # ---------- negative 2: finalising with the wrong digest is refused ----------
    wrong = "sha256:" + hashlib.sha256(layer + b"zz").hexdigest()
    status, headers, body = _http(
        "PUT", f"{gap_session}?digest={urllib.parse.quote(wrong)}", auth, b""
    )
    assert status == 400, (
        f"finalising with a mismatched digest returned {status} {body[:300]!r}, expected 400"
    )
    code, message = _oci_error_code(body)
    assert code == "BLOB_UPLOAD_INVALID", (
        f"the wrong-digest PUT reported OCI error code {code!r}, expected 'BLOB_UPLOAD_INVALID' "
        f"(note: NOT the spec's DIGEST_INVALID)"
    )
    assert message == "None of the provided layer digests match the calculated layer digest", (
        f"the wrong-digest PUT message was {message!r}"
    )
    # Effect-absent + control in one comparison: the digest that was never committed is
    # UNAVAILABLE while the one from session 1 is AVAILABLE.
    avail = {
        entry["layerDigest"]: entry["layerAvailability"]
        for entry in ecr.batch_check_layer_availability(
            repositoryName=repo, layerDigests=[wrong, digest]
        )["layers"]
    }
    assert avail == {wrong: "UNAVAILABLE", digest: "AVAILABLE"}, (
        f"BatchCheckLayerAvailability reported {avail!r}, expected the refused digest "
        f"UNAVAILABLE and the completed one AVAILABLE"
    )

    # ---------- negative 3: an undersized non-final part cannot be finalised ----------
    # ECR's own rule, absent from the OCI spec: only the LAST part may be under 5 MiB. Two 1 KiB
    # parts are accepted individually and then refused at finalisation.
    _, _, small_session = _start()
    status, headers, body = _patch(small_session, 0, layer[:1024])
    assert status == 201, f"small-part PATCH 1 returned {status} {body[:200]!r}, expected 201"
    small_session = _on_target(ctx, headers.get("location")) or small_session
    status, headers, body = _patch(small_session, 1024, layer[1024:2048])
    assert status == 201, f"small-part PATCH 2 returned {status} {body[:200]!r}, expected 201"
    small_session = _on_target(ctx, headers.get("location")) or small_session
    small = "sha256:" + hashlib.sha256(layer[:2048]).hexdigest()
    status, headers, body = _http(
        "PUT", f"{small_session}?digest={urllib.parse.quote(small)}", auth, b""
    )
    assert status == 400, (
        f"finalising two 1 KiB parts returned {status} {body[:300]!r}, expected 400"
    )
    code, message = _oci_error_code(body)
    assert code == "BLOB_UPLOAD_INVALID", (
        f"the undersized-part PUT reported OCI error code {code!r}, expected 'BLOB_UPLOAD_INVALID'"
    )
    assert message == "All layer parts except the last part should be at least 5MB", (
        f"the undersized-part PUT message was {message!r}"
    )
    avail = {
        entry["layerDigest"]: entry["layerAvailability"]
        for entry in ecr.batch_check_layer_availability(
            repositoryName=repo, layerDigests=[small]
        )["layers"]
    }
    assert avail == {small: "UNAVAILABLE"}, (
        f"BatchCheckLayerAvailability reported {avail!r} for the digest whose parts were too "
        f"small, expected UNAVAILABLE"
    )

    # ---------- ECR's two documented-by-absence session verbs ----------
    # The OCI spec defines GET (upload status) and DELETE (cancel) on the session URL. ECR
    # implements NEITHER: both fall through to the router's plain-text 404, and the session is
    # still live afterwards. An emulator built from the spec rather than from ECR answers
    # 204 here, which is the divergence.
    _, _, verb_session = _start()
    status, headers, body = _patch(verb_session, 0, layer[:1024])
    assert status == 201, f"verb-arm PATCH returned {status} {body[:200]!r}, expected 201"
    verb_session = _on_target(ctx, headers.get("location")) or verb_session
    status, headers, body = _http("GET", verb_session, auth)
    assert status == 404, (
        f"GET on the upload session returned {status} {body[:200]!r}; ECR does not implement "
        f"upload status and answers 404"
    )
    assert body == b"404 page not found\n", (
        f"GET on the upload session returned body {body[:200]!r}, expected the router's "
        f"plain-text 404 rather than an OCI error envelope"
    )
    status, headers, body = _http("DELETE", verb_session, auth)
    assert status == 404, (
        f"DELETE on the upload session returned {status} {body[:200]!r}; ECR does not implement "
        f"upload cancellation and answers 404"
    )
    # Control: the "cancelled" session is still live, which proves the 404 was a missing route
    # and not a silent cancellation.
    status, headers, body = _patch(verb_session, 1024, layer[1024:2048])
    assert status == 201, (
        f"a PATCH after the 404 DELETE returned {status} {body[:200]!r}, expected 201 -- the "
        f"session must still be live because nothing was cancelled"
    )
    assert headers.get("range") == "0-2047", (
        f"the session's range after the 404 DELETE was {headers.get('range')!r}, expected "
        f"'0-2047' -- the offset survived"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
