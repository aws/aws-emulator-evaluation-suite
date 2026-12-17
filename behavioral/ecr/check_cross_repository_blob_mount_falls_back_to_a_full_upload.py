"""cross-repository-blob-mount-falls-back-to-a-full-upload."""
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


_SUCCEEDED = object()


def _error_code(fn):
    """Call fn(); return its botocore error code, or the _SUCCEEDED sentinel (which no error
    code can equal) when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code")
    return _SUCCEEDED


def _create_repo(ecr, ctx, scenario, name=None, **kwargs):
    """CreateRepository + register a verified force-delete teardown; returns the repository dict."""
    name = name or ctx.unique_name("sim2real-behav-ecr-repo-")
    resp = ecr.create_repository(
        repositoryName=name, tags=[{"Key": "sim2real", "Value": scenario}], **kwargs
    )
    ctx.on_cleanup(lambda: _delete_repo_verified(ecr, name))
    return resp["repository"]


def _delete_repo_verified(ecr, name, timeout_s=60):
    """force=True is required: a repository holding images refuses a plain delete. ctx.on_cleanup
    swallows exceptions, so print before raising -- otherwise a failed delete leaks in silence."""
    code = _error_code(lambda: ecr.delete_repository(repositoryName=name, force=True))
    if code == "RepositoryNotFoundException":
        return
    if code is not _SUCCEEDED:
        print(f"LEAK: delete_repository({name}, force=True) failed with {code!r}")
        raise AssertionError(f"could not delete repository {name}: {code!r}")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if _error_code(
            lambda: ecr.describe_repositories(repositoryNames=[name])
        ) == "RepositoryNotFoundException":
            return
        time.sleep(1.0)
    print(f"LEAK: repository {name} still present {timeout_s}s after force delete")
    raise AssertionError(f"repository {name} still present {timeout_s}s after force delete")


def _sha256_digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _upload_layer(ecr, repo_name, data):
    """Single-part InitiateLayerUpload/UploadLayerPart/CompleteLayerUpload; returns (digest, size)."""
    digest = _sha256_digest(data)
    upload_id = ecr.initiate_layer_upload(repositoryName=repo_name)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo_name, uploadId=upload_id,
        partFirstByte=0, partLastByte=len(data) - 1, layerPartBlob=data,
    )
    ecr.complete_layer_upload(
        repositoryName=repo_name, uploadId=upload_id, layerDigests=[digest]
    )
    return digest, len(data)


def _gzip_tar(entries):
    """A real OCI/docker rootfs layer: gzip(tar) built with stdlib only, deterministic bytes."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for path, payload in entries:
            info = tarfile.TarInfo(name=path)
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


def _http(method, url, headers=None, data=None):
    """Raw HTTP; returns (status, lowercased-headers, body). 3xx and 4xx/5xx are returned, not raised."""
    req = urllib.request.Request(url, method=method, data=data)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with _OPENER.open(req) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        body = exc.read() if hasattr(exc, "read") else b""
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, body


def _registry_host(ctx):
    """The target's registry base URL: GetAuthorizationToken's proxyEndpoint, on the target."""
    data = ctx.client("ecr").get_authorization_token()["authorizationData"][0]
    return ctx.endpoint_url(data["proxyEndpoint"].rstrip("/"))


def _basic_auth(ecr):
    """GetAuthorizationToken's authorizationToken is already base64('AWS:<password>'), so it is
    the HTTP Basic credential verbatim."""
    data = ecr.get_authorization_token()["authorizationData"][0]
    return {"Authorization": f"Basic {data['authorizationToken']}"}, data["proxyEndpoint"]


def _fetch_blob(ctx, registry, repo, digest, auth):
    """Blob GET is a 307 to presigned S3; follow it WITHOUT the Authorization header, exactly as
    a conforming client does -- forwarding it makes S3 answer InvalidArgument."""
    status, headers, body = _http("GET", f"{registry}/v2/{repo}/blobs/{digest}", auth)
    assert status == 307, f"blob GET for {digest} answered {status!r}: {body[:300]!r}"
    dl_status, _dl_headers, blob = _http("GET", ctx.endpoint_url(headers["location"]))
    assert dl_status == 200, f"presigned blob download for {digest} answered {dl_status!r}"
    return blob


def _absolute(ctx, registry, location):
    """The Location a registry returns may be absolute or origin-relative; both are legal."""
    if location.startswith("/"):
        return f"{registry}{location}"
    return ctx.endpoint_url(location) if location else location


CHECK = "cross-repository-blob-mount-falls-back-to-a-full-upload"
GROUP = 'image-data-plane'
SERVICES = ['ecr']


@tags("axis:happy-path", "concern:data-plane", "dp:endpoint", "plane:data", "cap:c1")
def run(ctx) -> None:
    """A registry v2 cross-repository mount POST answers 202 with an upload session, not 201, and
    the digest stays UNAVAILABLE and unserved in the destination; completing that session with
    the whole body makes the destination serve the identical bytes."""
    ecr = ctx.client("ecr")
    registry = _registry_host(ctx)
    src = _create_repo(ecr, ctx, "blob-mount-src")["repositoryName"]
    dst = _create_repo(ecr, ctx, "blob-mount-dst")["repositoryName"]

    layer_gz, layer_raw = _gzip_tar([("sim2real/hello.txt", b"ecr-cross-repo-mount\n")])
    layer_digest, layer_size = _upload_layer(ecr, src, layer_gz)
    src_layers = ecr.batch_check_layer_availability(
        repositoryName=src, layerDigests=[layer_digest])["layers"][0]
    assert src_layers["layerAvailability"] == "AVAILABLE", (
        f"the source blob is not AVAILABLE, so a mount could not be expected to work at all: "
        f"{src_layers!r}"
    )

    auth, _proxy = _basic_auth(ecr)
    mount_status, mount_headers, mount_body = _http(
        "POST",
        f"{registry}/v2/{dst}/blobs/uploads/"
        f"?mount={layer_digest}&from={urllib.parse.quote(src, safe='')}",
        auth, data=b"")
    assert mount_status == 202, (
        f"the cross-repository mount answered {mount_status!r}; real ECR opens an ordinary upload "
        f"session (202) instead of mounting (201). body={mount_body[:300]!r}"
    )
    assert "docker-content-digest" not in mount_headers, (
        f"the mount response named a committed digest, which would mean the mount was honoured "
        f"after all: {mount_headers.get('docker-content-digest')!r}"
    )
    session = _absolute(ctx, registry, mount_headers.get("location") or "")
    parsed = urllib.parse.urlsplit(session)
    assert parsed.netloc == urllib.parse.urlsplit(registry).netloc and f"/v2/{dst}/blobs/uploads/" in parsed.path, (
        f"the mount fallback did not return an upload session on the destination repository: "
        f"{session!r}"
    )
    assert mount_headers.get("range", "").startswith("bytes=0-"), (
        f"the fallback session does not start at byte 0, so the client cannot tell it must send "
        f"the whole body: {mount_headers.get('range')!r}"
    )

    # Effect absent: nothing was linked into the destination.
    dst_layers = ecr.batch_check_layer_availability(
        repositoryName=dst, layerDigests=[layer_digest])["layers"][0]
    assert dst_layers["layerAvailability"] == "UNAVAILABLE", (
        f"the digest became available in the destination without any body being uploaded, so the "
        f"202 was a mount in disguise: {dst_layers!r}"
    )
    absent_status, absent_headers, absent_body = _http(
        "GET", f"{registry}/v2/{dst}/blobs/{layer_digest}", auth)
    assert absent_status == 404, (
        f"the destination serves a blob it never received: {absent_status!r} "
        f"{absent_headers.get('location')!r}"
    )
    assert json.loads(absent_body)["errors"][0]["code"] == "BLOB_UPLOAD_UNKNOWN", (
        f"unexpected distribution error code for a blob absent from the destination: "
        f"{absent_body[:300]!r}"
    )
    # ...and the source is untouched by the failed mount attempt.
    assert _sha256_digest(_fetch_blob(ctx, registry, src, layer_digest, auth)) == layer_digest, (
        "the source blob was disturbed by the mount attempt"
    )

    # The session the fallback handed back is a real one: completing it with the whole body works.
    separator = "&" if parsed.query else "?"
    put_status, put_headers, put_body = _http(
        "PUT", f"{session}{separator}digest={layer_digest}",
        {**auth, "Content-Type": "application/octet-stream"}, data=layer_gz)
    assert put_status == 201, (
        f"the upload session returned by the refused mount could not be completed: "
        f"{put_status!r} {put_body[:300]!r}"
    )
    assert put_headers.get("docker-content-digest") == layer_digest, (
        f"the fallback upload committed {put_headers.get('docker-content-digest')!r}, not "
        f"{layer_digest!r}"
    )

    settled = ecr.batch_check_layer_availability(
        repositoryName=dst, layerDigests=[layer_digest])["layers"][0]
    assert settled["layerAvailability"] == "AVAILABLE", (
        f"the destination still does not hold the blob after a full upload: {settled!r}"
    )
    assert settled["layerSize"] == layer_size, (
        f"the destination copy has the wrong size: {settled.get('layerSize')!r} != {layer_size!r}"
    )
    dst_blob = _fetch_blob(ctx, registry, dst, layer_digest, auth)
    assert _sha256_digest(dst_blob) == layer_digest, (
        f"the destination serves bytes that do not hash to the requested digest: "
        f"{_sha256_digest(dst_blob)!r} != {layer_digest!r}"
    )
    assert gzip.decompress(dst_blob) == layer_raw, (
        "the destination copy does not gunzip to the tar that was uploaded to the source"
    )
    assert dst_blob == _fetch_blob(ctx, registry, src, layer_digest, auth), (
        "the two repositories serve different bytes for the same digest"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
