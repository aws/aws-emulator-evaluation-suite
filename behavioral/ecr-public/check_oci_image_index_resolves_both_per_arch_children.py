"""oci-image-index-resolves-both-per-arch-children."""
from __future__ import annotations

import hashlib
import json
import re
import urllib.error
import urllib.request

from behavioral_harness import tags

CHECK = "oci-image-index-resolves-both-per-arch-children"
GROUP = 'registry-data-plane'
SERVICES = ['ecr-public']

OCI_MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
OCI_INDEX_MEDIA_TYPE = "application/vnd.oci.image.index.v1+json"
OCI_CONFIG_MEDIA_TYPE = "application/vnd.oci.image.config.v1+json"
OCI_LAYER_MEDIA_TYPE = "application/vnd.oci.image.layer.v1.tar+gzip"
DOCKER_LIST_MEDIA_TYPE = "application/vnd.docker.distribution.manifest.list.v2+json"

# NOTE: every byte pushed here is synthetic and meaningless. An ECR Public repository is
# world-visible on gallery.ecr.aws for as long as it exists, so nothing real may be pushed.


def _ecr_public(ctx):
    """ECR Public is a us-east-1-ONLY API (other regions answer `UnsupportedCommandException ...
    only supported in us-east-1`). Pinned through `ctx.client(..., region=)`."""
    return ctx.client("ecr-public", region="us-east-1")


def _create_repository(ctx, ecr, name=None, **kwargs):
    """CreateRepository, registering a force-delete teardown. Returns (name, response)."""
    name = name or ctx.unique_name("sim2real-behav-ecrpub-repo-")
    resp = ecr.create_repository(repositoryName=name, **kwargs)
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


def _anon_headers(base, repo_path, accept):
    """An anonymous pull-scoped bearer, the way a container client obtains one."""
    status, _, body = _http(_token_url(base, f"repository:{repo_path}:pull"))
    assert status == 200, f"the anonymous token exchange answered {status!r} {body[:200]!r}"
    return {"Authorization": f"Bearer {json.loads(body)['token']}", "Accept": accept}


def _describe_all_images(ecr, repository_name):
    """Fully paginated DescribeImages, so a membership assertion never reads page one alone."""
    details = []
    for page in ecr.get_paginator("describe_images").paginate(repositoryName=repository_name):
        details.extend(page["imageDetails"])
    return details


@tags("axis:happy-path", "concern:data-plane", "dp:endpoint", "plane:data", "cap:c1")
def run(ctx) -> None:
    """A multi-architecture OCI image index is stored as an index: PutImage accepts it under a tag,
    DescribeImages reports the index media type, and an anonymous pull returns the index bytes verbatim
    with each child digest independently pullable as its exact bytes, so the graph is not flattened.
    """
    ecr = _ecr_public(ctx)
    name, _ = _create_repository(ctx, ecr, tags=[{"Key": "sim2real-check", "Value": CHECK}])
    registry = ecr.describe_registries()["registries"][0]
    alias = _primary_alias(registry)
    repo_path = f"{alias}/{name}"
    base = _registry_base(ctx, registry)
    tag = "multi-arch"

    # --- one per-arch child manifest per architecture, each pushed BY DIGEST (untagged) ----------
    children = {}
    for arch in ("amd64", "arm64"):
        config_bytes = json.dumps(
            {"architecture": arch, "os": "linux", "repo": name}
        ).encode()
        layer_bytes = b"sim2real-oci-index-" + arch.encode() + name.encode() + bytes(range(48))
        config_digest = _upload_blob(ecr, name, config_bytes)
        layer_digest = _upload_blob(ecr, name, layer_bytes)
        child_manifest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": OCI_MANIFEST_MEDIA_TYPE,
                "config": {
                    "mediaType": OCI_CONFIG_MEDIA_TYPE,
                    "size": len(config_bytes),
                    "digest": config_digest,
                },
                "layers": [
                    {
                        "mediaType": OCI_LAYER_MEDIA_TYPE,
                        "size": len(layer_bytes),
                        "digest": layer_digest,
                    }
                ],
            },
            separators=(",", ":"),
        )
        child_digest = _sha256_digest(child_manifest.encode())
        pushed = ecr.put_image(
            repositoryName=name,
            imageManifest=child_manifest,
            imageManifestMediaType=OCI_MANIFEST_MEDIA_TYPE,
            imageDigest=child_digest,
        )["image"]
        assert pushed["imageId"]["imageDigest"] == child_digest, (
            f"the {arch} child was stored as {pushed['imageId']['imageDigest']!r}, "
            f"not {child_digest!r}"
        )
        assert "imageTag" not in pushed["imageId"], (
            f"a digest-only PutImage must not mint a tag: {pushed['imageId']!r}"
        )
        children[arch] = (child_digest, child_manifest)

    # --- the index itself, referencing both children, under a tag -------------------------------
    index_str = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": OCI_INDEX_MEDIA_TYPE,
            "manifests": [
                {
                    "mediaType": OCI_MANIFEST_MEDIA_TYPE,
                    "size": len(manifest.encode()),
                    "digest": digest,
                    "platform": {"architecture": arch, "os": "linux"},
                }
                for arch, (digest, manifest) in sorted(children.items())
            ],
        },
        separators=(",", ":"),
    )
    index_digest = _sha256_digest(index_str.encode())
    index_image = ecr.put_image(
        repositoryName=name,
        imageManifest=index_str,
        imageManifestMediaType=OCI_INDEX_MEDIA_TYPE,
        imageTag=tag,
    )["image"]
    assert index_image["imageId"]["imageDigest"] == index_digest, (
        f"the index was stored as {index_image['imageId']['imageDigest']!r}, not {index_digest!r}"
    )

    # --- the control plane must report it as an INDEX, not as a flattened image ------------------
    described = _describe_all_images(ecr, name)
    by_digest = {detail["imageDigest"]: detail for detail in described}
    assert sorted(by_digest) == sorted(
        [index_digest] + [digest for digest, _ in children.values()]
    ), (
        f"the repository holds {sorted(by_digest)!r}; expected the index plus exactly its two "
        f"children"
    )
    assert by_digest[index_digest]["imageManifestMediaType"] == OCI_INDEX_MEDIA_TYPE, (
        f"the index was recorded as {by_digest[index_digest].get('imageManifestMediaType')!r}"
    )
    assert by_digest[index_digest].get("imageTags") == [tag], (
        f"the index's tags read {by_digest[index_digest].get('imageTags')!r}, expected [{tag!r}]"
    )
    for arch, (digest, _manifest) in children.items():
        assert by_digest[digest]["imageManifestMediaType"] == OCI_MANIFEST_MEDIA_TYPE, (
            f"the {arch} child was recorded as "
            f"{by_digest[digest].get('imageManifestMediaType')!r}"
        )
        assert by_digest[digest].get("imageTags", []) == [], (
            f"the {arch} child was pushed untagged but carries "
            f"{by_digest[digest].get('imageTags')!r}"
        )

    # --- pull the index anonymously: the graph must come back verbatim ---------------------------
    index_accept = f"{OCI_INDEX_MEDIA_TYPE},{DOCKER_LIST_MEDIA_TYPE}"
    status, headers, body = _http(
        f"{base}/v2/{repo_path}/manifests/{tag}", _anon_headers(base, repo_path, index_accept)
    )
    assert status == 200, f"the anonymous index pull answered {status!r} {body[:300]!r}"
    assert body == index_str.encode(), (
        f"the registry served {body!r} for the index tag, not the {len(index_str)} pushed bytes"
    )
    assert headers.get("Content-Type") == OCI_INDEX_MEDIA_TYPE, (
        f"the index was served as {headers.get('Content-Type')!r}; a registry that flattened it to "
        f"one child would answer with a manifest media type"
    )
    pulled_index = json.loads(body)
    assert sorted(entry["digest"] for entry in pulled_index["manifests"]) == sorted(
        digest for digest, _ in children.values()
    ), f"the pulled index references {[e['digest'] for e in pulled_index['manifests']]!r}"
    assert {entry["platform"]["architecture"] for entry in pulled_index["manifests"]} == {
        "amd64",
        "arm64",
    }, f"the pulled index's platforms read {[e.get('platform') for e in pulled_index['manifests']]!r}"

    # --- and each child resolves on its own, byte-for-byte ---------------------------------------
    for arch, (digest, manifest) in sorted(children.items()):
        child_status, child_headers, child_body = _http(
            f"{base}/v2/{repo_path}/manifests/{digest}",
            _anon_headers(base, repo_path, OCI_MANIFEST_MEDIA_TYPE),
        )
        assert child_status == 200, (
            f"the {arch} child at {digest!r} answered {child_status!r} {child_body[:250]!r}"
        )
        assert child_body == manifest.encode(), (
            f"the {arch} child came back as {child_body!r}, not the {len(manifest)} pushed bytes"
        )
        assert child_headers.get("Content-Type") == OCI_MANIFEST_MEDIA_TYPE, (
            f"the {arch} child was served as {child_headers.get('Content-Type')!r}"
        )
        assert _sha256_digest(child_body) == digest, (
            f"the {arch} child hashes to {_sha256_digest(child_body)!r}, not {digest!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
