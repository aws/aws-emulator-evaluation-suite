"""registry-v2-push-is-visible-through-the-aws-api."""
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

# _http does NOT follow redirects: ECR answers a blob GET with a 307
# to a presigned S3 URL and urllib would forward the Authorization header, which S3 rejects.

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
            raise
        time.sleep(1.0)
    print(f"LEAK: repository {name} still present {timeout_s}s after force delete")
    raise AssertionError(f"repository {name} still present {timeout_s}s after force delete")


def _sha256_digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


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


def _absolute(ctx, registry, location):
    """The Location a registry returns may be absolute or origin-relative; both are legal."""
    if location.startswith("/"):
        return f"{registry}{location}"
    return ctx.endpoint_url(location) if location else location


CHECK = "registry-v2-push-is-visible-through-the-aws-api"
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
    """A push made only over the registry v2 API is visible to the ECR API: both blobs AVAILABLE
    at their sizes, DescribeImages with the digest, tag, media type and size, BatchGetImage with
    the exact manifest, and GetDownloadUrlForLayer serving the layer."""
    ecr = ctx.client("ecr")
    registry = _registry_host(ctx)
    repo = _create_repo(ecr, ctx, "v2-push")["repositoryName"]
    auth, _proxy = _basic_auth(ecr)

    layer_gz, layer_raw = _gzip_tar([("sim2real/pushed-over-v2.txt", b"ecr-v2-push\n")])
    layer_digest, layer_size = _sha256_digest(layer_gz), len(layer_gz)
    config = _image_config(_sha256_digest(layer_raw))
    config_digest, config_size = _sha256_digest(config), len(config)

    # Nothing is in the store yet: this is what makes the AVAILABLE below evidence.
    before = ecr.batch_check_layer_availability(
        repositoryName=repo, layerDigests=[layer_digest, config_digest]
    )["layers"]
    assert {layer["layerAvailability"] for layer in before} == {"UNAVAILABLE"}, (
        f"the blobs were already in the store before the push, so the push proves nothing: "
        f"{before!r}"
    )

    for label, blob, digest in (("layer", layer_gz, layer_digest),
                                ("config", config, config_digest)):
        start_status, start_headers, start_body = _http(
            "POST", f"{registry}/v2/{repo}/blobs/uploads/", auth, data=b"")
        assert start_status == 202, (
            f"the registry refused to open an upload session for the {label}: {start_status!r} "
            f"{start_body[:300]!r}"
        )
        assert start_headers.get("range", "").startswith("bytes=0-"), (
            f"the upload session reported no starting byte range, so a chunking client cannot "
            f"resume: {start_headers.get('range')!r}"
        )
        session = _absolute(ctx, registry, start_headers.get("location") or "")
        parsed = urllib.parse.urlsplit(session)
        assert parsed.netloc == urllib.parse.urlsplit(registry).netloc and f"/v2/{repo}/blobs/uploads/" in parsed.path, (
            f"the upload session Location does not name this repository on the registry host: "
            f"{session!r}"
        )
        separator = "&" if parsed.query else "?"
        put_status, put_headers, put_body = _http(
            "PUT", f"{session}{separator}digest={digest}",
            {**auth, "Content-Type": "application/octet-stream"}, data=blob)
        assert put_status == 201, (
            f"the monolithic PUT of the {label} blob was refused: {put_status!r} "
            f"{put_body[:300]!r}"
        )
        assert put_headers.get("docker-content-digest") == digest, (
            f"the registry committed the {label} blob under "
            f"{put_headers.get('docker-content-digest')!r}, not the digest the client sent "
            f"({digest!r})"
        )
        assert (put_headers.get("location") or "").endswith(f"/v2/{repo}/blobs/{digest}"), (
            f"the committed {label} blob Location is not its canonical blob URL: "
            f"{put_headers.get('location')!r}"
        )

    availability = {
        layer["layerDigest"]: layer
        for layer in ecr.batch_check_layer_availability(
            repositoryName=repo, layerDigests=[layer_digest, config_digest])["layers"]
    }
    assert {d: layer["layerAvailability"] for d, layer in availability.items()} == {
        layer_digest: "AVAILABLE", config_digest: "AVAILABLE"
    }, (
        f"blobs pushed over the registry protocol are not visible to the AWS API: "
        f"{availability!r}"
    )
    assert availability[layer_digest]["layerSize"] == layer_size, (
        f"the AWS API reports layerSize {availability[layer_digest].get('layerSize')!r} for a "
        f"blob pushed over /v2/ with {layer_size!r} bytes"
    )
    assert availability[config_digest]["layerSize"] == config_size, (
        f"the AWS API reports layerSize {availability[config_digest].get('layerSize')!r} for a "
        f"config blob pushed over /v2/ with {config_size!r} bytes"
    )

    manifest_str = _docker_manifest(config_digest, config_size, layer_digest, layer_size)
    expected_digest = _sha256_digest(manifest_str.encode())
    m_status, m_headers, m_body = _http(
        "PUT", f"{registry}/v2/{repo}/manifests/v2push",
        {**auth, "Content-Type": DOCKER_V2}, data=manifest_str.encode())
    assert m_status == 201, (
        f"the registry rejected the manifest push: {m_status!r} {m_body[:300]!r}"
    )
    assert m_headers.get("docker-content-digest") == expected_digest, (
        f"the manifest was committed under {m_headers.get('docker-content-digest')!r}, not the "
        f"content digest of the bytes pushed ({expected_digest!r})"
    )

    detail = ecr.describe_images(
        repositoryName=repo, imageIds=[{"imageDigest": expected_digest}]
    )["imageDetails"][0]
    assert detail["imageDigest"] == expected_digest, (
        f"DescribeImages reports a different digest than the push: {detail!r}"
    )
    assert detail["imageTags"] == ["v2push"], (
        f"the tag applied by the registry push is not visible in the AWS API: {detail!r}"
    )
    assert detail["imageManifestMediaType"] == DOCKER_V2, (
        f"the AWS API lost the media type the manifest was pushed with: {detail!r}"
    )
    assert detail["imageSizeInBytes"] == layer_size + config_size, (
        f"DescribeImages reports imageSizeInBytes {detail.get('imageSizeInBytes')!r}; the image "
        f"is a {layer_size}-byte layer plus a {config_size}-byte config"
    )

    fetched = ecr.batch_get_image(
        repositoryName=repo, imageIds=[{"imageTag": "v2push"}])["images"][0]
    assert fetched["imageManifest"] == manifest_str, (
        f"BatchGetImage returns different bytes than were pushed over /v2/: "
        f"{fetched['imageManifest'][:300]!r}"
    )

    # Close the loop the other way: the AWS pull path must serve a layer that only ever entered
    # the store through the distribution protocol.
    url = ecr.get_download_url_for_layer(
        repositoryName=repo, layerDigest=layer_digest)["downloadUrl"]
    dl_status, _dl_headers, blob = _http("GET", ctx.endpoint_url(url))
    assert dl_status == 200, f"GetDownloadUrlForLayer's URL returned {dl_status!r}: {blob[:200]!r}"
    assert _sha256_digest(blob) == layer_digest, (
        f"the AWS pull path served {_sha256_digest(blob)!r} for a blob pushed over /v2/ as "
        f"{layer_digest!r}; the two protocols are not one store"
    )
    assert gzip.decompress(blob) == layer_raw, (
        "the layer pushed over /v2/ does not gunzip to the original tar when pulled through the "
        "AWS API"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
