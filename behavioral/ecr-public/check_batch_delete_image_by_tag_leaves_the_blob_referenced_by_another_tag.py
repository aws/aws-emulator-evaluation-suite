"""batch-delete-image-by-tag-leaves-the-blob-referenced-by-another-tag."""
from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.request

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "batch-delete-image-by-tag-leaves-the-blob-referenced-by-another-tag"
GROUP = 'registry-data-plane'
SERVICES = ['ecr-public']

CONFIG_MEDIA_TYPE = "application/vnd.docker.container.image.v1+json"
LAYER_MEDIA_TYPE = "application/vnd.docker.image.rootfs.diff.tar.gzip"
MANIFEST_MEDIA_TYPE = "application/vnd.docker.distribution.manifest.v2+json"

# Both observable sides of a tag deletion are EVENTUALLY consistent on AWS: DescribeImages can
# answer the pre-delete tag set on an immediate read and converge within a second, and the
# pull path kept serving the deleted tag 200 for a moment before turning
# 404 {"errors":[{"code":"MANIFEST_UNKNOWN",...}]}. Both are therefore polled to an observable
# condition and EXHAUSTION IS A FAILURE -- a tag that never stops resolving is the defect under test.
_CONVERGE_BUDGET_S = 120.0

# NOTE: every byte pushed here is synthetic and meaningless. An ECR Public repository is
# world-visible on gallery.ecr.aws for as long as it exists, so nothing real may be pushed.


def _ecr_public(ctx):
    """ECR Public is a us-east-1-ONLY API (other regions answer `UnsupportedCommandException ...
    only supported in us-east-1`). Pinned through `ctx.client(..., region=)`."""
    return ctx.client("ecr-public", region="us-east-1")


def _create_repository(ctx, ecr, name=None, **kwargs):
    """CreateRepository, registering a force-delete teardown. Returns (name, response)."""
    name = name or ctx.unique_name("sim2real-behav-ecrpub-repo-")
    resp = ecr.create_repository(
        repositoryName=name,
        tags=[{"Key": "sim2real", "Value": "ecrpublic-behav"}],
        **kwargs,
    )
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=name, force=True))
    return name, resp


def _primary_alias(registry) -> str:
    primary = [a for a in registry["aliases"] if a.get("primaryRegistryAlias")]
    assert len(primary) == 1, f"expected exactly one primaryRegistryAlias, got {registry['aliases']!r}"
    return primary[0]["name"]


def _registry_base(ctx, registry) -> str:
    """The base URL serving the OCI Distribution v2 protocol: the host in the registry's own
    registryUri, on the target."""
    return ctx.endpoint_url(registry["registryUri"].split("/", 1)[0]).rstrip("/")


def _sha256_digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _upload_blob(ecr, repository_name, data: bytes) -> str:
    digest = _sha256_digest(data)
    upload_id = ecr.initiate_layer_upload(repositoryName=repository_name)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repository_name,
        uploadId=upload_id,
        partFirstByte=0,
        partLastByte=len(data) - 1,
        layerPartBlob=data,
    )
    ecr.complete_layer_upload(
        repositoryName=repository_name, uploadId=upload_id, layerDigests=[digest]
    )
    return digest


def _build_manifest(config_digest, config_size, layer_digest, layer_size) -> str:
    manifest = {
        "schemaVersion": 2,
        "mediaType": MANIFEST_MEDIA_TYPE,
        "config": {"mediaType": CONFIG_MEDIA_TYPE, "size": config_size, "digest": config_digest},
        "layers": [{"mediaType": LAYER_MEDIA_TYPE, "size": layer_size, "digest": layer_digest}],
    }
    return json.dumps(manifest, separators=(",", ":"))


def _http(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


_CHALLENGE_PARAM_RE = re.compile(r'(\w+)="([^"]*)"')


def _token_url(base, scope) -> str:
    """The token URL for ``scope`` at the realm and service the registry's own Bearer challenge on
    ``/v2/`` names."""
    status, headers, _ = _http(f"{base}/v2/")
    challenge = next((v for k, v in headers.items() if k.lower() == "www-authenticate"), "")
    params = dict(_CHALLENGE_PARAM_RE.findall(challenge))
    assert status == 401 and {"realm", "service"} <= params.keys(), (
        f"GET {base}/v2/ must answer the 401 Bearer challenge naming a realm and a service, got "
        f"{status!r} with Www-Authenticate={challenge!r}"
    )
    return f"{params['realm']}?service={params['service']}&scope={scope}"


def _anon_pull(base, repo_path, reference, accept=MANIFEST_MEDIA_TYPE):
    """A FRESH anonymous bearer per pull, then GET the reference."""
    status, _, body = _http(_token_url(base, f"repository:{repo_path}:pull"))
    assert status == 200, f"the anonymous token exchange answered {status!r} {body[:200]!r}"
    headers = {"Authorization": f"Bearer {json.loads(body)['token']}", "Accept": accept}
    return _http(f"{base}/v2/{repo_path}/manifests/{reference}", headers)


def _tags_for(ecr, repository_name, digest):
    """The tag set the fully-paginated DescribeImages reports for one digest, or None if the digest
    is absent. Paginated, so a repository with many images is read in full."""
    for page in ecr.get_paginator("describe_images").paginate(repositoryName=repository_name):
        for detail in page["imageDetails"]:
            if detail["imageDigest"] == digest:
                return sorted(detail.get("imageTags", []))
    return None


def _availability(ecr, repository_name, digests):
    resp = ecr.batch_check_layer_availability(
        repositoryName=repository_name, layerDigests=list(digests)
    )
    assert not resp.get("failures"), f"BatchCheckLayerAvailability failed: {resp!r}"
    return {lay["layerDigest"]: lay for lay in resp["layers"]}


@tags("axis:happy-path", "concern:data-plane", "dp:endpoint", "plane:data", "cap:c1")
def run(ctx) -> None:
    """Deleting one of two tags on the same digest removes only that reference: the survivor still
    serves the identical manifest, the shared layer stays available, and the deleted tag answers
    MANIFEST_UNKNOWN; deleting the last tag removes the image while the layer blob stays AVAILABLE.
    """
    ecr = _ecr_public(ctx)
    name, _ = _create_repository(ctx, ecr)
    registry = ecr.describe_registries()["registries"][0]
    alias = _primary_alias(registry)
    repo_path = f"{alias}/{name}"
    base = _registry_base(ctx, registry)

    config_bytes = json.dumps({"architecture": "amd64", "os": "linux", "repo": name}).encode()
    layer_bytes = b"sim2real-shared-layer-" + name.encode() + bytes(range(48))
    config_digest = _upload_blob(ecr, name, config_bytes)
    layer_digest = _upload_blob(ecr, name, layer_bytes)
    manifest_str = _build_manifest(
        config_digest, len(config_bytes), layer_digest, len(layer_bytes)
    )
    manifest_digest = _sha256_digest(manifest_str.encode())

    # --- ONE manifest, TWO tags -------------------------------------------------------------------
    for tag in ("keep", "drop"):
        pushed = ecr.put_image(
            repositoryName=name,
            imageManifest=manifest_str,
            imageManifestMediaType=MANIFEST_MEDIA_TYPE,
            imageTag=tag,
        )["image"]
        assert pushed["imageId"]["imageDigest"] == manifest_digest, (
            f"tagging the same manifest {tag!r} produced digest "
            f"{pushed['imageId']['imageDigest']!r}, not {manifest_digest!r} -- two tags must name "
            f"ONE image, not two"
        )
    assert _tags_for(ecr, name, manifest_digest) == ["drop", "keep"], (
        f"the digest carries {_tags_for(ecr, name, manifest_digest)!r}, expected both tags"
    )

    # --- BASELINE: both tags resolve on the pull path. This is the barrier. -----------------------
    for tag in ("keep", "drop"):
        deadline = time.time() + _CONVERGE_BUDGET_S
        status, _, body = _anon_pull(base, repo_path, tag)
        while body != manifest_str.encode() and time.time() < deadline:
            time.sleep(2.0)
            status, _, body = _anon_pull(base, repo_path, tag)
        assert status == 200 and body == manifest_str.encode(), (
            f"tag {tag!r} never resolved to the pushed manifest within {_CONVERGE_BUDGET_S}s: "
            f"{status!r} {body[:250]!r}"
        )

    # --- delete exactly one tag -------------------------------------------------------------------
    first_delete = ecr.batch_delete_image(
        repositoryName=name, imageIds=[{"imageTag": "drop"}]
    )
    assert not first_delete.get("failures"), f"deleting one of two tags failed: {first_delete!r}"
    assert [
        (item["imageDigest"], item.get("imageTag")) for item in first_delete["imageIds"]
    ] == [(manifest_digest, "drop")], (
        f"BatchDeleteImage acknowledged {first_delete['imageIds']!r}"
    )

    # --- the control plane converges to exactly the surviving tag ----------------------------------
    deadline = time.time() + _CONVERGE_BUDGET_S
    surviving = _tags_for(ecr, name, manifest_digest)
    while surviving != ["keep"] and time.time() < deadline:
        assert surviving == ["drop", "keep"], (
            f"DescribeImages reported an unexpected tag set mid-delete: {surviving!r}"
        )
        time.sleep(2.0)
        surviving = _tags_for(ecr, name, manifest_digest)
    assert surviving == ["keep"], (
        f"the digest still reports {surviving!r} after {_CONVERGE_BUDGET_S}s; deleting one tag must "
        f"leave exactly the other"
    )

    # --- the shared layer is untouched, at its exact size ------------------------------------------
    layers = _availability(ecr, name, [layer_digest, config_digest])
    assert layers[layer_digest]["layerAvailability"] == "AVAILABLE", (
        f"deleting one tag purged the shared layer: {layers[layer_digest]!r}"
    )
    assert layers[layer_digest]["layerSize"] == len(layer_bytes), (
        f"layerSize is {layers[layer_digest]['layerSize']!r}, expected {len(layer_bytes)!r}"
    )
    assert layers[config_digest]["layerAvailability"] == "AVAILABLE", (
        f"{layers[config_digest]!r}"
    )

    # --- the surviving tag still serves the exact bytes -------------------------------------------
    keep_status, _, keep_body = _anon_pull(base, repo_path, "keep")
    assert keep_status == 200, f"the surviving tag answered {keep_status!r} {keep_body[:250]!r}"
    assert keep_body == manifest_str.encode(), (
        f"the surviving tag now serves {keep_body[:200]!r}, not the pushed manifest"
    )

    # --- and the deleted tag stops resolving, with the registry's own not-found code ---------------
    deadline = time.time() + _CONVERGE_BUDGET_S
    drop_status, _, drop_body = _anon_pull(base, repo_path, "drop")
    while drop_status == 200 and time.time() < deadline:
        time.sleep(2.0)
        drop_status, _, drop_body = _anon_pull(base, repo_path, "drop")
    assert drop_status == 404, (
        f"the deleted tag still resolves with {drop_status!r} after {_CONVERGE_BUDGET_S}s"
    )
    assert [err["code"] for err in json.loads(drop_body)["errors"]] == ["MANIFEST_UNKNOWN"], (
        f"the deleted tag's refusal reads {drop_body[:250]!r}"
    )

    # --- deleting the LAST tag removes the image; the layer blob still survives ---------------------
    second_delete = ecr.batch_delete_image(
        repositoryName=name, imageIds=[{"imageTag": "keep"}]
    )
    assert not second_delete.get("failures"), f"{second_delete!r}"
    deadline = time.time() + _CONVERGE_BUDGET_S
    remaining = _tags_for(ecr, name, manifest_digest)
    while remaining is not None and time.time() < deadline:
        time.sleep(2.0)
        remaining = _tags_for(ecr, name, manifest_digest)
    assert remaining is None, (
        f"the image survived deletion of its last tag, still reporting {remaining!r}"
    )
    try:
        lookup = ecr.describe_images(
            repositoryName=name, imageIds=[{"imageDigest": manifest_digest}]
        )
        raise AssertionError(f"the deleted image is still describable by digest: {lookup!r}")
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == "ImageNotFoundException", (
            f"describing the deleted digest answered {exc.response['Error']['Code']!r}"
        )
        assert exc.response["Error"]["Message"] == f"The image with imageId {{imageDigest:'{manifest_digest}', imageTag:'null'}} does not exist within the repository with name '{name}' in the registry with id '{ctx.account}'", (
            f'expected the exact ImageNotFoundException message AWS returns, got {exc.response["Error"]["Message"]!r}'
        )
    after_layers = _availability(ecr, name, [layer_digest])
    assert after_layers[layer_digest]["layerAvailability"] == "AVAILABLE", (
        f"the layer blob was garbage-collected with its last referencing image: "
        f"{after_layers[layer_digest]!r} -- real AWS keeps it"
    )
    assert after_layers[layer_digest]["layerSize"] == len(layer_bytes), (
        f"{after_layers[layer_digest]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
