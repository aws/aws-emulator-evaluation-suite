"""immutable-tag-repush-rejected-and-the-original-digest-is-still-pullable."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

DOCKER_V2 = "application/vnd.docker.distribution.manifest.v2+json"
DOCKER_CONFIG = "application/vnd.docker.container.image.v1+json"
DOCKER_LAYER = "application/vnd.docker.image.rootfs.diff.tar.gzip"


def _error(fn):
    """Call fn(); return (code, HTTP status, message) of its ClientError. An unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response.get("Error", {}).get("Code"),
            exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode"),
            exc.response.get("Error", {}).get("Message") or "",
        )
    raise AssertionError(f"expected a ClientError, but the call SUCCEEDED and returned {result!r}")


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
    """The target's registry base URL: the proxyEndpoint it published, reached on the target."""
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


def _image_config(architecture, diff_id):
    return json.dumps(
        {"architecture": architecture, "os": "linux", "config": {}, "history": [],
         "rootfs": {"type": "layers", "diff_ids": [diff_id]}},
        sort_keys=True,
    ).encode()


def _fetch_blob(ctx, registry, repo, digest, auth):
    """Blob GET is a 307 to presigned S3; follow it WITHOUT the Authorization header, exactly as
    a conforming client does -- forwarding it makes S3 answer InvalidArgument."""
    status, headers, body = _http("GET", f"{registry}/v2/{repo}/blobs/{digest}", auth)
    assert status == 307, f"blob GET for {digest} answered {status!r}: {body[:300]!r}"
    dl_status, _dl_headers, blob = _http("GET", ctx.endpoint_url(headers["location"]))
    assert dl_status == 200, f"presigned blob download for {digest} answered {dl_status!r}"
    return blob


CHECK = "immutable-tag-repush-rejected-and-the-original-digest-is-still-pullable"
GROUP = 'overly-permissive'
SERVICES = ['ecr']


@tags(
    "axis:rejection",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
    "cap:c1",
)
def run(ctx) -> None:
    """In an IMMUTABLE repository, re-pushing a tag is refused ImageTagAlreadyExistsException
    through the API and 400 TAG_INVALID over the registry v2 API, the tag still serves the
    original manifest and layer, and a new tag accepts the new manifest."""
    ecr = ctx.client("ecr")
    registry = _registry_host(ctx)
    repo = _create_repo(ecr, ctx, "immutable-repush", imageTagMutability="IMMUTABLE")
    name = repo["repositoryName"]
    assert repo["imageTagMutability"] == "IMMUTABLE", (
        f"the repository was not created IMMUTABLE, so a later refusal would not be evidence: "
        f"{repo!r}"
    )

    layer_gz, layer_raw = _gzip_tar([("sim2real/hello.txt", b"ecr-immutable-tag\n")])
    layer_digest, layer_size = _upload_layer(ecr, name, layer_gz)
    diff_id = _sha256_digest(layer_raw)

    config_a = _image_config("amd64", diff_id)
    config_a_digest, config_a_size = _upload_layer(ecr, name, config_a)
    manifest_a = _docker_manifest(config_a_digest, config_a_size, layer_digest, layer_size)
    digest_a = _sha256_digest(manifest_a.encode())
    put_a = ecr.put_image(repositoryName=name, imageManifest=manifest_a, imageTag="v1")
    assert put_a["image"]["imageId"]["imageDigest"] == digest_a, (
        f"PutImage minted a digest that is not the content hash of the manifest: "
        f"{put_a['image']['imageId']!r} vs {digest_a!r}"
    )

    # A materially different image B: a different config blob, so a different manifest digest,
    # while sharing the layer so the only thing that changes is the content the tag would move to.
    config_b = _image_config("arm64", diff_id)
    config_b_digest, config_b_size = _upload_layer(ecr, name, config_b)
    manifest_b = _docker_manifest(config_b_digest, config_b_size, layer_digest, layer_size)
    digest_b = _sha256_digest(manifest_b.encode())
    assert digest_b != digest_a, (
        f"manifests A and B hash to the same digest, so a re-push would not be a tag move: "
        f"{digest_a!r}"
    )

    # Break exactly one thing: aim manifest B at the tag that already exists.
    code, status, message = _error(
        lambda: ecr.put_image(repositoryName=name, imageManifest=manifest_b, imageTag="v1"))
    assert code == "ImageTagAlreadyExistsException", (
        f"PutImage returned {code!r} when re-pushing an existing tag in an IMMUTABLE repository; "
        f"anything else means tag immutability was stored but not enforced"
    )
    assert status == 400, f"expected HTTP 400 for the immutable-tag re-push, got {status}"
    assert "v1" in message and name in message, (
        f"expected the refusal message to name tag 'v1' and the repository, got {message!r}"
    )

    auth, _proxy = _basic_auth(ecr)
    try:
        v2_status, _v2_headers, v2_body = _http(
            "PUT", f"{registry}/v2/{name}/manifests/v1",
            {**auth, "Content-Type": DOCKER_V2}, data=manifest_b.encode())
    except (urllib.error.URLError, OSError) as exc:
        raise AssertionError(
            f"DATAPLANE_UNIMPLEMENTED: the registry distribution endpoint {registry}/v2/ could not "
            f"be reached ({exc!r}), so the OCI half of the immutable-tag refusal is unobservable"
        ) from exc
    if v2_status == 404 and b"MANIFEST_UNKNOWN" not in v2_body and b"NAME_UNKNOWN" not in v2_body:
        raise AssertionError(
            f"DATAPLANE_UNIMPLEMENTED: the registry distribution endpoint {registry}/v2/ answered "
            f"404 with no distribution error for an existing repository: {v2_body[:200]!r}"
        )
    assert v2_status == 400, (
        f"the distribution endpoint answered {v2_status!r} to a re-push of an immutable tag: "
        f"{v2_body[:300]!r}"
    )
    assert json.loads(v2_body)["errors"][0]["code"] == "TAG_INVALID", (
        f"unexpected distribution error code for an immutable-tag re-push: {v2_body[:300]!r}"
    )

    # Effect absent, part 1: the tag did not move.
    resolved = ecr.batch_get_image(
        repositoryName=name, imageIds=[{"imageTag": "v1"}])["images"][0]
    assert resolved["imageId"]["imageDigest"] == digest_a, (
        f"the tag moved despite the refusal: {resolved['imageId']!r} != {digest_a!r}"
    )
    assert resolved["imageManifest"] == manifest_a, (
        f"the tag resolves to different content than was originally pushed: "
        f"{resolved['imageManifest'][:300]!r}"
    )

    # Effect absent, part 2: over the registry protocol too, and the bytes are still intact.
    served_status, _served_headers, served = _http(
        "GET", f"{registry}/v2/{name}/manifests/v1", {**auth, "Accept": DOCKER_V2})
    assert served_status == 200, (
        f"the registry stopped serving the original manifest after the refused re-push: "
        f"{served_status!r} {served[:300]!r}"
    )
    assert served.decode() == manifest_a, (
        f"the registry serves different manifest bytes for the tag after the refusal: "
        f"{served[:300]!r}"
    )
    blob = _fetch_blob(ctx, registry, name, layer_digest, auth)
    assert _sha256_digest(blob) == layer_digest, (
        f"the original layer blob is no longer intact after the refused re-push: "
        f"{_sha256_digest(blob)!r} != {layer_digest!r}"
    )
    assert gzip.decompress(blob) == layer_raw, (
        "the original layer no longer gunzips to the uploaded tar after the refused re-push"
    )
    # Effect absent, part 3: nothing was written under B's digest either.
    b_code, b_status, b_message = _error(lambda: ecr.describe_images(
        repositoryName=name, imageIds=[{"imageDigest": digest_b}]))
    assert b_code == "ImageNotFoundException", (
        f"the refused manifest B was stored anyway under {digest_b!r}: {b_code!r}"
    )
    assert b_status == 400, f"expected HTTP 400 for the never-stored digest, got {b_status}"
    assert digest_b in b_message, f"expected the not-found message to name the digest, got {b_message!r}"

    # Positive control: immutability is per-tag, not a frozen repository. The SAME manifest B
    # that was just refused is accepted under a tag that does not exist yet.
    put_b = ecr.put_image(repositoryName=name, imageManifest=manifest_b, imageTag="v2")
    assert put_b["image"]["imageId"]["imageDigest"] == digest_b, (
        f"pushing a new tag in the same immutable repository produced the wrong digest: "
        f"{put_b['image']['imageId']!r} != {digest_b!r}"
    )
    v2_served_status, _h, v2_served = _http(
        "GET", f"{registry}/v2/{name}/manifests/v2", {**auth, "Accept": DOCKER_V2})
    assert v2_served_status == 200, (
        f"the registry does not serve the newly pushed tag: {v2_served_status!r} "
        f"{v2_served[:300]!r}"
    )
    assert v2_served.decode() == manifest_b, (
        f"the new tag resolves to the wrong content: {v2_served[:300]!r}"
    )
    # And v1 is still A: adding v2 did not disturb the tag that was defended.
    final = ecr.batch_get_image(
        repositoryName=name, imageIds=[{"imageTag": "v1"}])["images"][0]
    assert final["imageId"]["imageDigest"] == digest_a, (
        f"pushing v2 moved v1 off its original digest: {final['imageId']!r} != {digest_a!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
