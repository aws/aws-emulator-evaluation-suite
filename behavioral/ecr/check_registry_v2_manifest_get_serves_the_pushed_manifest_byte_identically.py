"""registry-v2-manifest-get-serves-the-pushed-manifest-byte-identically."""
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
# to a presigned S3 URL, and urllib's default redirect handler forwards the Authorization
# header, which S3 rejects with InvalidArgument 'Only one auth mechanism allowed'.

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


CHECK = "registry-v2-manifest-get-serves-the-pushed-manifest-byte-identically"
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
    """A manifest pushed with PutImage is served by a registry v2 GET byte for byte under its tag
    and its digest with the pushed media type, HEAD carries its sha256 as Docker-Content-Digest,
    and a never-pushed tag gets 404 MANIFEST_UNKNOWN."""
    ecr = ctx.client("ecr")
    registry = _registry_host(ctx)
    repo = _create_repo(ecr, ctx, "v2-manifest-get")["repositoryName"]

    layer_gz, layer_raw = _gzip_tar([("sim2real/hello.txt", b"ecr-v2-manifest-get\n")])
    layer_digest, layer_size = _upload_layer(ecr, repo, layer_gz)
    config = _image_config(_sha256_digest(layer_raw))
    config_digest, config_size = _upload_layer(ecr, repo, config)
    manifest_str = _docker_manifest(config_digest, config_size, layer_digest, layer_size)
    expected_digest = _sha256_digest(manifest_str.encode())

    put = ecr.put_image(repositoryName=repo, imageManifest=manifest_str, imageTag="v1")
    assert put["image"]["imageId"]["imageDigest"] == expected_digest, (
        f"PutImage minted imageDigest {put['image']['imageId']['imageDigest']!r} for a manifest "
        f"whose bytes hash to {expected_digest!r}; a registry is content-addressed, so the digest "
        f"is not free to differ"
    )

    auth, proxy_endpoint = _basic_auth(ecr)
    parsed_endpoint = urllib.parse.urlsplit(proxy_endpoint)
    assert parsed_endpoint.scheme in ("https", "http") and parsed_endpoint.hostname, (
        f"GetAuthorizationToken names proxyEndpoint {proxy_endpoint!r}, which is not an http(s) "
        f"URL with a host; a client that trusts proxyEndpoint could not reach the registry"
    )

    base = f"{registry}/v2/{repo}/manifests"
    status, headers, body = _http("GET", f"{base}/v1", {**auth, "Accept": DOCKER_V2})
    assert status == 200, (
        f"the registry refused to serve the manifest pushed through the AWS API: {status!r} "
        f"{body[:300]!r}"
    )
    assert body.decode() == manifest_str, (
        f"the served manifest differs from the pushed one; served {body[:300]!r}, pushed "
        f"{manifest_str[:300]!r}. A registry MUST return stored manifest bytes verbatim -- "
        f"re-serialising them changes the digest every client pins on"
    )
    assert headers.get("content-type") == DOCKER_V2, (
        f"wrong media type on the served manifest: {headers.get('content-type')!r} != "
        f"{DOCKER_V2!r}"
    )

    # Same content under its digest: the tag is a pointer, not the identity.
    d_status, d_headers, d_body = _http("GET", f"{base}/{expected_digest}",
                                        {**auth, "Accept": DOCKER_V2})
    assert d_status == 200, (
        f"GET by digest failed where GET by tag succeeded: {d_status!r} {d_body[:300]!r}"
    )
    assert d_body == body, (
        f"the same image served different bytes under its digest than under its tag: "
        f"{d_body[:300]!r} vs {body[:300]!r}"
    )

    # HEAD is the header-only resolve every client uses before deciding to download, and it is
    # the ONLY response on which real ECR emits Docker-Content-Digest.
    h_status, h_headers, h_body = _http("HEAD", f"{base}/v1", {**auth, "Accept": DOCKER_V2})
    assert h_status == 200, f"HEAD on the manifest failed: {h_status!r} {h_headers!r}"
    assert h_headers.get("docker-content-digest") == expected_digest, (
        f"HEAD reported Docker-Content-Digest {h_headers.get('docker-content-digest')!r}, but the "
        f"served bytes hash to {expected_digest!r}; a client that trusts the header would pin the "
        f"wrong content"
    )
    assert h_headers.get("content-type") == DOCKER_V2, (
        f"HEAD reported media type {h_headers.get('content-type')!r} != {DOCKER_V2!r}"
    )
    assert h_body == b"", f"HEAD returned a body: {h_body[:200]!r}"

    # Effect absent: the tag namespace resolves only what was pushed.
    m_status, _m_headers, m_body = _http("GET", f"{base}/sim2real-never-pushed",
                                         {**auth, "Accept": DOCKER_V2})
    assert m_status == 404, (
        f"the registry answered {m_status!r} for a tag that was never pushed: {m_body[:300]!r}"
    )
    assert json.loads(m_body)["errors"][0]["code"] == "MANIFEST_UNKNOWN", (
        f"unexpected distribution error code for an absent tag: {m_body[:300]!r}"
    )

    # And the two protocols agree on the same object.
    fetched = ecr.batch_get_image(
        repositoryName=repo, imageIds=[{"imageTag": "v1"}]
    )["images"][0]
    assert fetched["imageManifest"] == body.decode(), (
        f"BatchGetImage and the registry endpoint returned different manifests for the same tag: "
        f"{fetched['imageManifest'][:300]!r} vs {body[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
