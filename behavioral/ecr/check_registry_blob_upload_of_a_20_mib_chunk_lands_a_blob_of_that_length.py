"""registry-blob-upload-of-a-20-mib-chunk-lands-a-blob-of-that-length."""
from __future__ import annotations

import hashlib
import random
import re
import time
import urllib.parse

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "registry-blob-upload-of-a-20-mib-chunk-lands-a-blob-of-that-length"
GROUP = "registry-protocol"
SERVICES = ["ecr"]

_CHUNK = 20 * 1024 * 1024
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _remove_repository(ecr, name):
    """Force-delete the repository and wait until DescribeRepositories no longer finds it."""
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "RepositoryNotFoundException":
            return
        raise
    for _ in range(30):
        try:
            ecr.describe_repositories(repositoryNames=[name])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RepositoryNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"repository {name!r} still listed a minute after its force delete")


def _send(ctx, method, url, token, *, body=None, extra=None):
    """One registry request with the Basic token; redirects are answers, not followed."""
    headers = {"Authorization": f"Basic {token}", **(extra or {})}
    try:
        return requests.request(
            method, url, headers=headers, data=body, timeout=300,
            allow_redirects=False, verify=ctx.http_verify,
        )
    except (requests.ConnectionError, requests.Timeout) as exc:
        raise AssertionError(f"nothing answered {method} {url}: {exc}") from exc


def _session_url(ctx, registry, location):
    """The upload session the registry named in Location, absolute or relative to the registry."""
    if urllib.parse.urlsplit(location).scheme:
        return ctx.endpoint_url(location)
    return urllib.parse.urljoin(registry + "/", location)


@tags(
    "axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
    "dp:endpoint", "plane:data",
)
def run(ctx) -> None:
    """A registry blob upload of one 20 MiB PATCH reports range 0-20971519, finalises under the
    sha256 of those bytes, and HEAD of the blob reports Content-Length 20971520.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/registry_auth.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-ecr-regchunk-")
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _remove_repository(ecr, repo))

    auth = ecr.get_authorization_token()["authorizationData"][0]
    assert not (p := ctx.published_url_mismatch(auth["proxyEndpoint"])), p
    registry = ctx.endpoint_url(auth["proxyEndpoint"]).rstrip("/")
    token = auth["authorizationToken"]

    chunk = random.Random(repo).randbytes(_CHUNK)
    digest = "sha256:" + hashlib.sha256(chunk).hexdigest()

    opened = _send(ctx, "POST", f"{registry}/v2/{repo}/blobs/uploads/", token)
    assert opened.status_code == 202, (
        f"POST /v2/<repo>/blobs/uploads/ answered {opened.status_code}, expected 202: "
        f"{opened.content[:300]!r}"
    )
    # The opened session names its smallest non-final chunk; a 20 MiB chunk is at or above it.
    min_chunk = opened.headers.get("OCI-Chunk-Min-Length", "")
    assert min_chunk.isdigit() and 0 < int(min_chunk) <= _CHUNK, (
        f"the opened session advertised OCI-Chunk-Min-Length {min_chunk!r}, expected a byte "
        f"count in 1..{_CHUNK}"
    )
    location = opened.headers.get("Location", "")
    session = _session_url(ctx, registry, location)
    prefix = f"/v2/{repo}/blobs/uploads/"
    path = urllib.parse.urlsplit(session).path
    upload_uuid = path[len(prefix):] if path.startswith(prefix) else ""
    assert _UUID.fullmatch(upload_uuid), (
        f"the session Location {location!r} is not {prefix}<lowercase uuid>"
    )

    patched = _send(ctx, "PATCH", session, token, body=chunk, extra={
        "Content-Type": "application/octet-stream",
        "Content-Range": f"0-{_CHUNK - 1}",
    })
    got = (patched.status_code, patched.headers.get("Range"),
           patched.headers.get("Docker-Upload-UUID"))
    want = (201, f"0-{_CHUNK - 1}", upload_uuid)
    assert got == want, (
        f"PATCH of {_CHUNK} bytes answered (status, Range, Docker-Upload-UUID) {got!r}, "
        f"expected {want!r}: {patched.content[:300]!r}"
    )
    next_location = patched.headers.get("Location", "")
    session = _session_url(ctx, registry, next_location)
    assert urllib.parse.urlsplit(session).path == path, (
        f"the PATCH Location {next_location!r} does not name the open session {path!r}"
    )

    finish = f"{session}?{urllib.parse.urlencode({'digest': digest})}"
    put = _send(ctx, "PUT", finish, token, body=b"")
    got = (put.status_code, put.headers.get("Docker-Content-Digest"))
    assert got == (201, digest), (
        f"PUT ?digest= answered (status, Docker-Content-Digest) {got!r}, expected "
        f"(201, {digest!r}): {put.content[:300]!r}"
    )

    head = _send(ctx, "HEAD", f"{registry}/v2/{repo}/blobs/{digest}", token)
    got = (head.status_code, head.headers.get("Content-Length"),
           head.headers.get("Docker-Content-Digest"))
    assert got == (200, str(_CHUNK), digest), (
        f"HEAD of the blob answered (status, Content-Length, Docker-Content-Digest) {got!r}, "
        f"expected (200, {str(_CHUNK)!r}, {digest!r})"
    )

    found = ecr.batch_check_layer_availability(repositoryName=repo, layerDigests=[digest])
    layers = [(x["layerDigest"], x["layerAvailability"], x["layerSize"]) for x in found["layers"]]
    assert layers == [(digest, "AVAILABLE", _CHUNK)], (
        f"BatchCheckLayerAvailability reported {layers!r} for the registry-pushed blob, "
        f"expected {[(digest, 'AVAILABLE', _CHUNK)]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
