"""force-deleting-a-repository-removes-its-manifest-but-not-a-shared-blob-elsewhere."""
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
    """Call fn(); return its (code, message). An unexpected SUCCESS raises, so a target that
    accepts what AWS refuses cannot read as a code mismatch."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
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
    """force=True is required: a repository holding images refuses a plain delete. Idempotent, so
    it is safe both as the in-check delete and as the teardown for a repository already gone.
    ctx.on_cleanup swallows exceptions, so print before raising -- otherwise a failed delete leaks
    in silence."""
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


CHECK = "force-deleting-a-repository-removes-its-manifest-but-not-a-shared-blob-elsewhere"
GROUP = 'repository-lifecycle'
SERVICES = ['ecr']


@tags(
    "axis:rejection",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:control",
    "plane:data",
    "cap:c1",
)
def run(ctx) -> None:
    """After DeleteRepository with force=true, the registry v2 API answers 404 NAME_UNKNOWN for
    the deleted repository and the API RepositoryNotFoundException, while a second repository
    holding the same layer still serves that blob byte for byte and its own manifest."""
    ecr = ctx.client("ecr")
    registry = _registry_host(ctx)
    repo_a = _create_repo(ecr, ctx, "force-delete-a")["repositoryName"]
    repo_b = _create_repo(ecr, ctx, "force-delete-b")["repositoryName"]

    # One layer, uploaded independently into both repositories: same digest, two references.
    shared_gz, shared_raw = _gzip_tar([("sim2real/shared.txt", b"ecr-shared-layer\n")])
    diff_id = _sha256_digest(shared_raw)
    digest_in_a, size_a = _upload_layer(ecr, repo_a, shared_gz)
    digest_in_b, size_b = _upload_layer(ecr, repo_b, shared_gz)
    assert digest_in_a == digest_in_b and size_a == size_b, (
        f"the two repositories did not receive the same layer digest, so nothing is shared: "
        f"{digest_in_a!r} vs {digest_in_b!r}"
    )
    shared_layer_digest = digest_in_a

    # Distinct manifests, so B's survival is a claim about B's own content and not about A's.
    config_a = _image_config("amd64", diff_id)
    config_a_digest, config_a_size = _upload_layer(ecr, repo_a, config_a)
    manifest_a = _docker_manifest(config_a_digest, config_a_size, shared_layer_digest, size_a)
    ecr.put_image(repositoryName=repo_a, imageManifest=manifest_a, imageTag="a1")

    config_b = _image_config("arm64", diff_id)
    config_b_digest, config_b_size = _upload_layer(ecr, repo_b, config_b)
    manifest_b = _docker_manifest(config_b_digest, config_b_size, shared_layer_digest, size_b)
    digest_b = _sha256_digest(manifest_b.encode())
    ecr.put_image(repositoryName=repo_b, imageManifest=manifest_b, imageTag="b1")
    assert manifest_a != manifest_b, "the two manifests are identical, so B proves nothing about B"

    auth, _proxy = _basic_auth(ecr)
    for repo, manifest in ((repo_a, manifest_a), (repo_b, manifest_b)):
        status, _headers, body = _http(
            "GET", f"{registry}/v2/{repo}/manifests/{'a1' if repo == repo_a else 'b1'}",
            {**auth, "Accept": DOCKER_V2})
        assert status == 200 and body.decode() == manifest, (
            f"repository {repo} was not servable before the delete, so the delete proves nothing: "
            f"{status!r} {body[:300]!r}"
        )
    baseline_blob = _fetch_blob(ctx, registry, repo_b, shared_layer_digest, auth)
    assert _sha256_digest(baseline_blob) == shared_layer_digest, (
        f"B's copy of the shared blob was already wrong before the delete: "
        f"{_sha256_digest(baseline_blob)!r}"
    )

    # Break exactly one thing: force-delete A. force=True is required -- A holds an image, and a
    # plain delete is refused with RepositoryNotEmptyException.
    code, message = _error(lambda: ecr.delete_repository(repositoryName=repo_a))
    assert code == "RepositoryNotEmptyException", (
        f"a repository holding an image must refuse a delete that does not pass force=True: {code!r}"
    )
    expected = f"The repository with name '{repo_a}' in registry with id '{ctx.account}' cannot be deleted because it still contains images"
    assert message == expected, f"expected message {expected!r}, got {message!r}"
    _delete_repo_verified(ecr, repo_a)

    code, message = _error(lambda: ecr.describe_repositories(repositoryNames=[repo_a]))
    assert code == "RepositoryNotFoundException", (
        f"the AWS API still reports repository A after a verified force delete: {code!r}"
    )
    expected = f"The repository with name '{repo_a}' does not exist in the registry with id '{ctx.account}'"
    assert message == expected, f"expected message {expected!r}, got {message!r}"
    gone_status, gone_headers, gone_body = _http(
        "GET", f"{registry}/v2/{repo_a}/manifests/a1", {**auth, "Accept": DOCKER_V2})
    assert gone_status == 404, (
        f"the deleted repository still answers on the registry endpoint: {gone_status!r} "
        f"{gone_body[:300]!r}"
    )
    assert json.loads(gone_body)["errors"][0]["code"] == "NAME_UNKNOWN", (
        f"unexpected distribution error code for a deleted repository: {gone_body[:300]!r}"
    )
    assert manifest_a.encode() not in gone_body, (
        f"the 404 for a deleted repository leaked its manifest: {gone_body[:300]!r}"
    )
    # Effect absent on A's blob route too, under the repository-scoped NAME_UNKNOWN.
    a_blob_status, _abh, a_blob_body = _http(
        "GET", f"{registry}/v2/{repo_a}/blobs/{shared_layer_digest}", auth)
    assert a_blob_status == 404, (
        f"the deleted repository still serves its blobs: {a_blob_status!r}"
    )
    assert json.loads(a_blob_body)["errors"][0]["code"] == "NAME_UNKNOWN", (
        f"unexpected distribution error code for a deleted repository's blob: "
        f"{a_blob_body[:300]!r}"
    )

    # Positive control: B is completely intact -- its manifest, its digest, and its copy of the
    # shared content.
    b_status, _bh, b_manifest = _http(
        "GET", f"{registry}/v2/{repo_b}/manifests/b1", {**auth, "Accept": DOCKER_V2})
    assert b_status == 200, (
        f"deleting A took B's manifest with it: {b_status!r} {b_manifest[:300]!r}"
    )
    assert b_manifest.decode() == manifest_b, (
        f"deleting A disturbed B's manifest bytes: {b_manifest[:300]!r}"
    )
    b_detail = ecr.describe_images(
        repositoryName=repo_b, imageIds=[{"imageDigest": digest_b}])["imageDetails"][0]
    assert b_detail["imageTags"] == ["b1"], (
        f"deleting A disturbed B's tags: {b_detail!r}"
    )
    b_blob = _fetch_blob(ctx, registry, repo_b, shared_layer_digest, auth)
    assert _sha256_digest(b_blob) == shared_layer_digest, (
        f"the shared blob was destroyed along with repository A: {_sha256_digest(b_blob)!r} != "
        f"{shared_layer_digest!r}"
    )
    assert b_blob == baseline_blob, (
        "B's copy of the shared blob changed when A was deleted"
    )
    assert gzip.decompress(b_blob) == shared_raw, (
        "the surviving shared blob no longer gunzips to the uploaded tar"
    )
    b_layers = ecr.batch_check_layer_availability(
        repositoryName=repo_b, layerDigests=[shared_layer_digest])["layers"][0]
    assert b_layers["layerAvailability"] == "AVAILABLE", (
        f"the AWS API reports the shared layer unavailable in B after A was deleted: {b_layers!r}"
    )
    assert b_layers["layerSize"] == size_b, (
        f"the surviving layer changed size: {b_layers.get('layerSize')!r} != {size_b!r}"
    )

    # And the deleted name is reusable: NAME_UNKNOWN was a namespace fact, not a tombstone that
    # keeps the repository half-alive.
    reused = _create_repo(ecr, ctx, "force-delete-a-reused", name=repo_a)
    assert reused["repositoryName"] == repo_a, f"the deleted name was not reusable: {reused!r}"
    assert ecr.list_images(repositoryName=repo_a)["imageIds"] == [], (
        f"the recreated repository inherited the deleted repository's images: "
        f"{ecr.list_images(repositoryName=repo_a)['imageIds']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
