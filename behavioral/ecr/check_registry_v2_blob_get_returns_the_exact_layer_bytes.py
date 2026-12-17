"""registry-v2-blob-get-returns-the-exact-layer-bytes."""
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

# _http does NOT follow redirects -- see the docstring.

DOCKER_V2 = "application/vnd.docker.distribution.manifest.v2+json"
DOCKER_CONFIG = "application/vnd.docker.container.image.v1+json"
DOCKER_LAYER = "application/vnd.docker.image.rootfs.diff.tar.gzip"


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
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "RepositoryNotFoundException":
            return
        print(f"LEAK: delete_repository({name}, force=True) failed with {code!r}")
        raise AssertionError(f"could not delete repository {name}: {code!r}") from exc
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            ecr.describe_repositories(repositoryNames=[name])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RepositoryNotFoundException":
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


def _basic_auth(ecr):
    """GetAuthorizationToken's authorizationToken is already base64('AWS:<password>'), so it is
    the HTTP Basic credential verbatim."""
    data = ecr.get_authorization_token()["authorizationData"][0]
    return {"Authorization": f"Basic {data['authorizationToken']}"}, data["proxyEndpoint"]


def _docker_manifest(config_digest, config_size, layer_digest, layer_size):
    return json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": DOCKER_V2,
            "config": {"mediaType": DOCKER_CONFIG, "size": config_size,
                       "digest": config_digest},
            "layers": [{"mediaType": DOCKER_LAYER, "size": layer_size,
                        "digest": layer_digest}],
        },
        sort_keys=True,
    )


def _image_config(diff_id):
    return json.dumps(
        {"architecture": "amd64", "os": "linux", "config": {}, "history": [],
         "rootfs": {"type": "layers", "diff_ids": [diff_id]}},
        sort_keys=True,
    ).encode()


CHECK = "registry-v2-blob-get-returns-the-exact-layer-bytes"
GROUP = 'image-data-plane'
SERVICES = ['ecr']


@tags(
    "axis:happy-path",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
    "cap:c1",
)
def run(ctx) -> None:
    """A registry v2 blob GET answers 307 to a presigned URL whose bytes hash to the digest and
    gunzip to the uploaded tar, HEAD reports each blob's digest and the media type its manifest
    declares, and a never-uploaded digest gets 404 BLOB_UPLOAD_UNKNOWN."""
    ecr = ctx.client("ecr")
    repo = _create_repo(ecr, ctx, "v2-blob-get")["repositoryName"]

    layer_gz, layer_raw = _gzip_tar([
        ("sim2real/hello.txt", b"ecr-v2-blob-get\n"),
        ("sim2real/second.txt", b"a second entry so the tar is not a single block\n"),
    ])
    layer_digest, layer_size = _upload_layer(ecr, repo, layer_gz)
    config = _image_config(_sha256_digest(layer_raw))
    config_digest, config_size = _upload_layer(ecr, repo, config)
    availability = ecr.batch_check_layer_availability(
        repositoryName=repo, layerDigests=[layer_digest]
    )["layers"][0]
    assert availability["layerAvailability"] == "AVAILABLE", (
        f"the uploaded layer is not AVAILABLE, so a later 404 would not be evidence: "
        f"{availability!r}"
    )
    # The manifest is what tells the registry which blob is a layer and which is a config; both
    # arrived through the same undifferentiated upload API.
    ecr.put_image(
        repositoryName=repo,
        imageManifest=_docker_manifest(config_digest, config_size, layer_digest, layer_size),
        imageTag="v1",
    )

    auth, proxy = _basic_auth(ecr)
    registry = ctx.endpoint_url(proxy.rstrip("/"))
    blob_url = f"{registry}/v2/{repo}/blobs/{layer_digest}"

    status, headers, body = _http("GET", blob_url, auth)
    assert status == 307, (
        f"the registry answered {status!r} for a blob GET instead of the 307 redirect real ECR "
        f"serves; body={body[:300]!r}"
    )
    location = headers.get("location")
    parsed = urllib.parse.urlsplit(location or "")
    assert parsed.scheme in ("https", "http") and parsed.netloc, (
        f"the blob redirect does not point at an http(s) host: {location!r}"
    )
    assert "X-Amz-Signature" in urllib.parse.parse_qs(parsed.query), (
        f"the blob redirect target carries no SigV4 signature, so it is not a presigned URL a "
        f"credential-free client could follow: {parsed.query[:300]!r}"
    )

    # Follow it with no Authorization header, exactly as a conforming client does.
    dl_status, dl_headers, blob = _http("GET", ctx.endpoint_url(location))
    assert dl_status == 200, (
        f"the presigned blob URL returned {dl_status!r}: {blob[:300]!r}"
    )
    assert _sha256_digest(blob) == layer_digest, (
        f"the served blob hashes to {_sha256_digest(blob)!r}, not the requested digest "
        f"{layer_digest!r}; the registry did not return the stored content"
    )
    assert len(blob) == layer_size, (
        f"blob length changed in the store: served {len(blob)!r} bytes, uploaded {layer_size!r}"
    )
    assert gzip.decompress(blob) == layer_raw, (
        "the served blob does not gunzip to the uploaded tar, so it is not a usable rootfs layer "
        "even though its length matched"
    )
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(blob)), mode="r") as tar:
        assert tar.getnames() == ["sim2real/hello.txt", "sim2real/second.txt"], (
            f"the round-tripped layer does not contain the uploaded entries: {tar.getnames()!r}"
        )
    assert dl_headers.get("content-type") == "application/octet-stream", (
        f"the presigned blob download declared {dl_headers.get('content-type')!r}; a layer body "
        f"is opaque bytes and must not be served as anything a client would try to interpret"
    )

    # HEAD resolves the blob without transferring it, and unlike GET it answers in-band.
    h_status, h_headers, h_body = _http("HEAD", blob_url, auth)
    assert h_status == 200, f"HEAD on the blob failed: {h_status!r} {h_headers!r}"
    assert h_headers.get("docker-content-digest") == layer_digest, (
        f"HEAD reported Docker-Content-Digest {h_headers.get('docker-content-digest')!r} != "
        f"{layer_digest!r}"
    )
    assert h_headers.get("content-type") == DOCKER_LAYER, (
        f"HEAD declared the blob media type {h_headers.get('content-type')!r} != {DOCKER_LAYER!r}; "
        f"the registry must resolve a blob's type through the manifest that references it, not "
        f"guess one from the bytes"
    )
    assert h_body == b"", f"HEAD on a blob returned a body: {h_body[:200]!r}"

    # The config blob went in through the identical upload API and comes out typed differently,
    # purely because the manifest referenced it in the config position.
    config_url = f"{registry}/v2/{repo}/blobs/{config_digest}"
    c_status, c_headers, _c_body = _http("HEAD", config_url, auth)
    assert c_status == 200, f"HEAD on the config blob failed: {c_status!r} {c_headers!r}"
    assert c_headers.get("docker-content-digest") == config_digest, (
        f"HEAD reported Docker-Content-Digest {c_headers.get('docker-content-digest')!r} != "
        f"{config_digest!r} for the config blob"
    )
    assert c_headers.get("content-type") == DOCKER_CONFIG, (
        f"the config blob is typed {c_headers.get('content-type')!r} != {DOCKER_CONFIG!r} even "
        f"though the manifest declares it in the config position"
    )
    cfg_status, cfg_headers, _cfg = _http("GET", config_url, auth)
    assert cfg_status == 307, f"config blob GET answered {cfg_status!r}"
    cfg_dl_status, _h, cfg_bytes = _http("GET", ctx.endpoint_url(cfg_headers["location"]))
    assert cfg_dl_status == 200, f"presigned config download answered {cfg_dl_status!r}"
    assert cfg_bytes == config, (
        f"the config blob did not round-trip byte-for-byte: {cfg_bytes[:300]!r} vs "
        f"{config[:300]!r}"
    )
    assert json.loads(cfg_bytes)["rootfs"]["diff_ids"] == [_sha256_digest(layer_raw)], (
        f"the round-tripped config no longer names the uncompressed layer it was built for: "
        f"{cfg_bytes[:300]!r}"
    )

    # Effect absent: a well-formed digest nobody uploaded is not served, and no redirect is
    # minted for it either. An emulator that signs a URL per request rather than per stored blob
    # fails right here.
    absent = _sha256_digest(b"sim2real-ecr-v2-never-uploaded-blob")
    a_status, a_headers, a_body = _http("GET", f"{registry}/v2/{repo}/blobs/{absent}",
                                       auth)
    assert a_status == 404, (
        f"the registry answered {a_status!r} for a digest that was never uploaded "
        f"(location={a_headers.get('location')!r}, body={a_body[:300]!r})"
    )
    assert json.loads(a_body)["errors"][0]["code"] == "BLOB_UPLOAD_UNKNOWN", (
        f"unexpected distribution error code for an absent blob: {a_body[:300]!r}"
    )
    assert "location" not in a_headers, (
        f"the registry minted a redirect for a blob it does not hold: "
        f"{a_headers.get('location')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
