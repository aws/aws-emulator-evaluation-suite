"""e2e-image-push-pull-teardown."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time
import urllib.error
import urllib.request

from behavioral_harness import tags

CHECK = "e2e-image-push-pull-teardown"
GROUP = "e2e"
SERVICES = ["ecr-public"]

_REALM_RE = re.compile(r'realm="([^"]+)"')
_SERVICE_RE = re.compile(r'service="([^"]+)"')

# Measured against real AWS: GET /v2/<repo>/blobs/<digest> answers 404 NAME_UNKNOWN for a few
# seconds after PutImage even though the manifest path is already 200, so the blob GET below is
# polled to an observable condition. Exhaustion is a failure, never a skip -- a registry that
# accepts the bytes and never serves them is exactly the defect this check exists to catch.
_BLOB_BUDGET_S = 180.0


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "concern:representation", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An image pushed to ECR Public is described under its tag and digest and pulled back
    anonymously over the registry v2 API with the exact manifest bytes, Content-Type and layer
    bytes; after DeleteRepository, describe is refused RepositoryNotFoundException."""
    ecr = _regional_client(ctx, "ecr-public")
    repo_name = ctx.unique_name("sim2real-e2e-repo-").lower()

    repo = ecr.create_repository(
        repositoryName=repo_name,
        tags=[{"Key": "sim2real", "Value": "ecrpublic-e2e"}],
    )["repository"]
    ctx.on_cleanup(lambda: _delete_repo_if_present(ecr, repo_name))
    assert repo["repositoryName"] == repo_name, (
        f"CreateRepository returned name {repo['repositoryName']!r}, expected {repo_name!r}"
    )

    config_bytes = json.dumps(
        {"architecture": "amd64", "os": "linux", "config": {}, "rootfs": {"type": "layers", "diff_ids": []}}
    ).encode("utf-8")
    layer_bytes = _gzip_empty_tar()
    config_digest = _upload_blob(ecr, repo_name, config_bytes)
    layer_digest = _upload_blob(ecr, repo_name, layer_bytes)

    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {
            "mediaType": "application/vnd.docker.container.image.v1+json",
            "size": len(config_bytes),
            "digest": config_digest,
        },
        "layers": [
            {
                "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                "size": len(layer_bytes),
                "digest": layer_digest,
            }
        ],
    }
    manifest_bytes = json.dumps(manifest).encode("utf-8")
    put_resp = ecr.put_image(
        repositoryName=repo_name,
        imageManifest=manifest_bytes.decode("utf-8"),
        imageManifestMediaType="application/vnd.docker.distribution.manifest.v2+json",
        imageTag="v1",
    )
    expected_manifest_digest = "sha256:" + hashlib.sha256(manifest_bytes).hexdigest()
    assert put_resp["image"]["imageId"]["imageDigest"] == expected_manifest_digest, (
        f"PutImage returned digest {put_resp['image']['imageId']['imageDigest']!r}, expected "
        f"the manifest's own sha256 {expected_manifest_digest!r}"
    )

    # Obtain an authorization token usable against the pushed image's registry.
    auth = ecr.get_authorization_token()["authorizationData"]
    decoded = base64.b64decode(auth["authorizationToken"]).decode("utf-8")
    user, _, token = decoded.partition(":")
    assert user == "AWS", f"authorization token decoded to user {user!r}, expected 'AWS'"
    assert len(token) > 0, "authorization token password half was empty"
    assert auth["expiresAt"].timestamp() > time.time(), (
        f"authorization token expiresAt {auth['expiresAt']!r} is not in the future"
    )

    # The image must be discoverable via the control plane before teardown.
    images = ecr.describe_images(repositoryName=repo_name)["imageDetails"]
    assert len(images) == 1, f"DescribeImages returned {len(images)} images, expected exactly 1"
    assert images[0]["imageDigest"] == expected_manifest_digest, (
        f"DescribeImages reported digest {images[0]['imageDigest']!r}, expected "
        f"{expected_manifest_digest!r}"
    )
    assert "v1" in images[0].get("imageTags", []), (
        f"DescribeImages reported tags {images[0].get('imageTags', [])!r}, expected 'v1' present"
    )

    # Discoverability via the control plane is not the same claim as "pullable": a write-only
    # sink can record digests and answer DescribeImages correctly while never actually serving
    # the bytes back. Prove the stronger claim by pulling for real, anonymously, over the OCI
    # Distribution v2 protocol -- the same protocol `docker pull` speaks.
    registry = ecr.describe_registries()["registries"][0]
    alias = _primary_alias(registry)
    repo_path = f"{alias}/{repo_name}"
    base = _registry_base(ctx, registry)
    manifest_media_type = manifest["mediaType"]

    manifest_url = f"{base}/v2/{repo_path}/manifests/v1"
    challenge_status, challenge_headers, _ = _http(manifest_url)
    assert challenge_status == 401, (
        f"unauthenticated GET {manifest_url!r} answered {challenge_status!r}, expected the 401 "
        f"Bearer challenge that starts the OCI Distribution v2 handshake"
    )
    realm_match = _REALM_RE.search(challenge_headers.get("Www-Authenticate", ""))
    service_match = _SERVICE_RE.search(challenge_headers.get("Www-Authenticate", ""))
    assert realm_match and service_match, (
        f"401 challenge carried no Bearer realm and service: Www-Authenticate="
        f"{challenge_headers.get('Www-Authenticate', '')!r}"
    )
    token_status, _, token_body = _http(
        f"{realm_match.group(1)}?service={service_match.group(1)}&scope=repository:{repo_path}:pull"
    )
    assert token_status == 200, f"anonymous pull token exchange answered {token_status!r}"
    pull_headers = {
        "Authorization": f"Bearer {json.loads(token_body)['token']}",
        "Accept": manifest_media_type,
    }

    manifest_status, manifest_headers, manifest_body = _http(manifest_url, pull_headers)
    assert manifest_status == 200, (
        f"pulling the manifest by tag answered {manifest_status!r}: {manifest_body[:300]!r}"
    )
    assert manifest_body == manifest_bytes, (
        f"the registry served {len(manifest_body)} manifest bytes that do not match the "
        f"{len(manifest_bytes)} bytes pushed"
    )
    assert manifest_headers.get("Content-Type") == manifest_media_type, (
        f"manifest pull Content-Type was {manifest_headers.get('Content-Type')!r}, expected "
        f"{manifest_media_type!r}"
    )

    blob_headers = {"Authorization": pull_headers["Authorization"], "Accept": "*/*"}
    blob_url = f"{base}/v2/{repo_path}/blobs/{layer_digest}"
    deadline = time.time() + _BLOB_BUDGET_S
    blob_status, _, blob_body = _http(blob_url, blob_headers)
    while blob_status != 200 and time.time() < deadline:
        time.sleep(2.0)
        blob_status, _, blob_body = _http(blob_url, blob_headers)
    assert blob_status == 200, (
        f"the layer blob was still unservable after {_BLOB_BUDGET_S}s: {blob_status!r} "
        f"{blob_body[:300]!r} -- the registry accepted the bytes and never served them"
    )
    assert blob_body == layer_bytes, (
        f"the registry served {len(blob_body)} layer bytes; {len(layer_bytes)} were pushed"
    )

    # Delete the (non-empty) repository -- must force, since it still holds an image.
    ecr.delete_repository(repositoryName=repo_name, force=True)

    # The delete must have propagated: a subsequent describe reports not-found,
    # not a stale/empty success.
    code, code_msg = _error_code(lambda: ecr.describe_repositories(repositoryNames=[repo_name]))
    assert code == "RepositoryNotFoundException", (
        f"describe_repositories after delete returned code {code!r}, expected "
        f"RepositoryNotFoundException"
    )
    expected_code_msg = f"The repository with name '{repo_name}' does not exist in the registry with id '{ctx.account}'"
    assert code_msg == expected_code_msg, f"expected message {expected_code_msg!r}, got {code_msg!r}"


def _regional_client(ctx, service: str, region: str = "us-east-1"):
    """A ctx client for ``service`` pinned to ``region``: ecr-public (and CloudFormation's
    AWS::ECR::PublicRepository) is served only from us-east-1, and ctx.client keeps the
    target's endpoint, so one code path serves AWS and an emulator."""
    return ctx.client(service, region=region)


def _error_code(fn):
    """Call fn(); return the ClientError (code, message). An unexpected success raises."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a ClientError, but the call succeeded and returned {result!r}")


def _primary_alias(registry) -> str:
    primary = [a for a in registry["aliases"] if a.get("primaryRegistryAlias")]
    assert len(primary) == 1, f"expected exactly one primaryRegistryAlias, got {registry['aliases']!r}"
    return primary[0]["name"]


def _registry_base(ctx, registry) -> str:
    """The base URL serving the OCI Distribution v2 protocol: the host in the registry's own
    registryUri, on the target."""
    return ctx.endpoint_url(registry["registryUri"].split("/", 1)[0]).rstrip("/")


def _http(url, headers=None):
    """A bare GET returning (status, headers, body). No credentials beyond what the caller
    passes are ever attached -- the pull path under test is the anonymous one."""
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def _gzip_empty_tar() -> bytes:
    import gzip
    import io

    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        gz.write(b"")
    return buf.getvalue()


def _upload_blob(ecr, repo_name: str, blob: bytes) -> str:
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()
    upload_id = ecr.initiate_layer_upload(repositoryName=repo_name)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo_name,
        uploadId=upload_id,
        partFirstByte=0,
        partLastByte=len(blob) - 1,
        layerPartBlob=blob,
    )
    ecr.complete_layer_upload(
        repositoryName=repo_name, uploadId=upload_id, layerDigests=[digest]
    )
    return digest


def _delete_repo_if_present(ecr, repo_name: str) -> None:
    from botocore.exceptions import ClientError

    try:
        ecr.delete_repository(repositoryName=repo_name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
