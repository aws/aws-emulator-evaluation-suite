"""retagging-repoints-the-anonymous-pull-path."""
from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.request

from behavioral_harness import tags

CHECK = "retagging-repoints-the-anonymous-pull-path"
GROUP = 'registry-data-plane'
SERVICES = ['ecr-public']

CONFIG_MEDIA_TYPE = "application/vnd.docker.container.image.v1+json"
LAYER_MEDIA_TYPE = "application/vnd.docker.image.rootfs.diff.tar.gzip"
MANIFEST_MEDIA_TYPE = "application/vnd.docker.distribution.manifest.v2+json"

# Measured on real AWS: the pull path repointed at 0.2 s. Polled anyway, because a CDN-fronted read
# path is exactly where a stale-cache defect would live, and EXHAUSTION IS A FAILURE -- a registry
# that keeps serving the old digest under a moved tag is the defect this check exists to catch.
_REPOINT_BUDGET_S = 120.0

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


def _anon_pull(base, repo_path, reference):
    """A FRESH anonymous bearer per pull, then GET the reference. Freshness matters: a token cached
    across the retag could mask a stale read behind a stale credential."""
    status, _, body = _http(_token_url(base, f"repository:{repo_path}:pull"))
    assert status == 200, f"the anonymous token exchange answered {status!r} {body[:200]!r}"
    headers = {
        "Authorization": f"Bearer {json.loads(body)['token']}",
        "Accept": MANIFEST_MEDIA_TYPE,
    }
    return _http(f"{base}/v2/{repo_path}/manifests/{reference}", headers)


def _push_manifest(ecr, repository_name, seed):
    """A full data-plane push of a manifest whose bytes are unique to `seed`. Returns
    (manifest_str, manifest_digest)."""
    config_bytes = json.dumps(
        {"architecture": "amd64", "os": "linux", "seed": seed, "repo": repository_name}
    ).encode()
    layer_bytes = f"sim2real-retag-{seed}-{repository_name}".encode() + bytes(range(48))
    config_digest = _upload_blob(ecr, repository_name, config_bytes)
    layer_digest = _upload_blob(ecr, repository_name, layer_bytes)
    manifest_str = _build_manifest(
        config_digest, len(config_bytes), layer_digest, len(layer_bytes)
    )
    return manifest_str, _sha256_digest(manifest_str.encode())


@tags("axis:happy-path", "concern:data-plane", "dp:endpoint", "plane:data", "cap:c1")
def run(ctx) -> None:
    """Moving a tag to a different manifest repoints the anonymous pull path: the tag first serves
    manifest A's exact bytes, then B's after PutImage reuses it, while A stays pullable by digest and
    is reported untagged by the control plane.
    """
    ecr = _ecr_public(ctx)

    name, _ = _create_repository(
        ctx,
        ecr,
        tags=[
            {"Key": "sim2real-managed", "Value": "true"},
            {"Key": "sim2real-check", "Value": CHECK},
        ],
    )
    registry = ecr.describe_registries()["registries"][0]
    alias = _primary_alias(registry)
    repo_path = f"{alias}/{name}"
    base = _registry_base(ctx, registry)
    tag = "moving"

    manifest_a, digest_a = _push_manifest(ecr, name, "first")
    manifest_b, digest_b = _push_manifest(ecr, name, "second")
    assert digest_a != digest_b, (
        f"the two manifests hashed identically ({digest_a!r}); the retag would prove nothing"
    )

    ecr.put_image(
        repositoryName=name,
        imageManifest=manifest_a,
        imageManifestMediaType=MANIFEST_MEDIA_TYPE,
        imageTag=tag,
    )

    # --- BASELINE: the pull path resolves the tag to A. This is the barrier for the retag. -------
    deadline = time.time() + _REPOINT_BUDGET_S
    status, _, body = _anon_pull(base, repo_path, tag)
    while body != manifest_a.encode() and time.time() < deadline:
        time.sleep(2.0)
        status, _, body = _anon_pull(base, repo_path, tag)
    assert status == 200 and body == manifest_a.encode(), (
        f"the tag never resolved to manifest A over the pull path within {_REPOINT_BUDGET_S}s: "
        f"{status!r} {body[:300]!r}"
    )

    # --- break exactly one thing: the tag now names B ---------------------------------------------
    retagged = ecr.put_image(
        repositoryName=name,
        imageManifest=manifest_b,
        imageManifestMediaType=MANIFEST_MEDIA_TYPE,
        imageTag=tag,
    )["image"]
    assert retagged["imageId"]["imageDigest"] == digest_b, (
        f"the retag stored {retagged['imageId']['imageDigest']!r}, not {digest_b!r}"
    )
    assert retagged["imageId"]["imageTag"] == tag, f"{retagged['imageId']!r}"

    # --- the pull path must repoint. Exhaustion FAILS. -------------------------------------------
    deadline = time.time() + _REPOINT_BUDGET_S
    status, headers, body = _anon_pull(base, repo_path, tag)
    while body != manifest_b.encode() and time.time() < deadline:
        assert body == manifest_a.encode(), (
            f"the pull path answered neither manifest after the retag: {status!r} {body[:300]!r}"
        )
        time.sleep(2.0)
        status, headers, body = _anon_pull(base, repo_path, tag)
    assert status == 200, f"the post-retag pull answered {status!r} {body[:300]!r}"
    assert body == manifest_b.encode(), (
        f"the pull path still resolves {tag!r} to the OLD manifest after "
        f"{_REPOINT_BUDGET_S}s -- a client would silently receive {digest_a!r} instead of "
        f"{digest_b!r}"
    )
    assert _sha256_digest(body) == digest_b, (
        f"the served manifest hashes to {_sha256_digest(body)!r}, not {digest_b!r}"
    )
    assert headers.get("Content-Type") == MANIFEST_MEDIA_TYPE, f"{headers.get('Content-Type')!r}"

    # --- A survives the retag: still resolvable BY DIGEST, and reported untagged ------------------
    a_status, _, a_body = _anon_pull(base, repo_path, digest_a)
    assert a_status == 200, (
        f"the retag made the previously-tagged manifest unpullable by digest: {a_status!r} "
        f"{a_body[:250]!r}"
    )
    assert a_body == manifest_a.encode(), (
        f"pulling {digest_a!r} by digest returned {a_body[:200]!r}"
    )

    described = []
    for page in ecr.get_paginator("describe_images").paginate(repositoryName=name):
        described.extend(page["imageDetails"])
    by_digest = {detail["imageDigest"]: detail for detail in described}
    assert sorted(by_digest) == sorted([digest_a, digest_b]), (
        f"the repository holds {sorted(by_digest)!r}, expected exactly both manifests"
    )
    assert by_digest[digest_b].get("imageTags") == [tag], (
        f"B's tags read {by_digest[digest_b].get('imageTags')!r}, expected [{tag!r}]"
    )
    assert by_digest[digest_a].get("imageTags", []) == [], (
        f"A kept the moved tag: {by_digest[digest_a].get('imageTags')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
