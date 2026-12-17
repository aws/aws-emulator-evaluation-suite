"""pushed-image-is-anonymously-pullable-over-the-registry-v2-api."""
from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.request

from behavioral_harness import tags

CHECK = "pushed-image-is-anonymously-pullable-over-the-registry-v2-api"
GROUP = 'registry-data-plane'
SERVICES = ['ecr-public']

CONFIG_MEDIA_TYPE = "application/vnd.docker.container.image.v1+json"
LAYER_MEDIA_TYPE = "application/vnd.docker.image.rootfs.diff.tar.gzip"
MANIFEST_MEDIA_TYPE = "application/vnd.docker.distribution.manifest.v2+json"

# The blob path lags the manifest path after PutImage: GET /manifests/<tag> answers 200 within
# about a second while GET /blobs/<digest> still answers
# 404 {"errors":[{"code":"NAME_UNKNOWN",...}]} and turns 200 only after up to 10 s. So the blob GET is
# polled to an observable condition and EXHAUSTION IS A FAILURE, never a skip -- a registry that
# never serves the bytes is the exact defect this check exists to catch.
_BLOB_BUDGET_S = 180.0


def _public_ecr_host(host: str) -> bool:
    """``public.ecr.<domain>``: the ECR Public service labels lead, then the target's own domain."""
    labels = host.split(".")
    return labels[:2] == ["public", "ecr"] and len(labels) > 2 and all(labels[2:])


# NOTE: every byte pushed here is synthetic and meaningless. An ECR Public repository is
# world-visible on gallery.ecr.aws for as long as it exists, so nothing real may be pushed.

_REALM_RE = re.compile(r'realm="([^"]+)"')
_SERVICE_RE = re.compile(r'service="([^"]+)"')


def _ecr_public(ctx):
    """ECR Public is a us-east-1-ONLY API: in other regions every operation answers
    `UnsupportedCommandException: <Op> command is only supported in us-east-1.` The region is
    pinned through `ctx.client(..., region=)` so an emulator run still reaches the emulator's
    endpoint (only `region_name` changes) while a real-AWS run resolves the one live endpoint."""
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


def _sha256_digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _upload_blob(ecr, repository_name, data: bytes) -> str:
    """Initiate -> UploadPart -> Complete for a single blob; return its sha256 digest."""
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
    """A bare GET returning (status, headers, body). No credentials are ever attached: the pull
    path under test is the ANONYMOUS one."""
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def _registry_base(ctx, registry) -> str:
    """The base URL serving the OCI Distribution v2 protocol: the host in the registry's own
    registryUri, on the target."""
    return ctx.endpoint_url(registry["registryUri"].split("/", 1)[0]).rstrip("/")


@tags("axis:happy-path", "concern:data-plane", "dp:endpoint", "plane:data", "cap:c1")
def run(ctx) -> None:
    """An image pushed through the layer-upload APIs and PutImage is served by the public registry: after
    the 401 Bearer challenge, an anonymous OCI Distribution v2 GET returns the pushed manifest bytes for
    the tag and the byte-identical layer blob, so the registry is not a write-only sink.
    """
    ecr = _ecr_public(ctx)

    # The alias is read off the new repository's OWN repositoryUri: an account with no ecr-public
    # repository yet answers describe_registries() with aliases=[], as the primary alias is
    # provisioned with the first repository; repositoryUri carries it either way.
    name, created = _create_repository(
        ctx, ecr, tags=[{"Key": "sim2real-check", "Value": CHECK}]
    )
    created_uri = created["repository"]["repositoryUri"]
    host, _, path = created_uri.partition("/")
    alias, _, repo_name = path.partition("/")
    assert _public_ecr_host(host) and alias and repo_name == name, (
        f"repositoryUri {created_uri!r} did not match the public.ecr.<domain>/<alias>/<name> shape"
    )

    registry = ecr.describe_registries()["registries"][0]
    assert alias == _primary_alias(registry), (
        f"the alias embedded in repositoryUri ({alias!r}) does not match the registry's own "
        f"reported primaryRegistryAlias ({_primary_alias(registry)!r})"
    )

    repo_path = f"{alias}/{name}"
    base = _registry_base(ctx, registry)
    tag = "anon-pullable"

    config_bytes = json.dumps({"architecture": "amd64", "os": "linux", "repo": name}).encode()
    layer_bytes = b"sim2real-anon-pull-layer-" + name.encode() + bytes(range(64))
    config_digest = _upload_blob(ecr, name, config_bytes)
    layer_digest = _upload_blob(ecr, name, layer_bytes)

    manifest_str = _build_manifest(
        config_digest, len(config_bytes), layer_digest, len(layer_bytes)
    )
    manifest_digest = _sha256_digest(manifest_str.encode())
    image = ecr.put_image(
        repositoryName=name,
        imageManifest=manifest_str,
        imageManifestMediaType=MANIFEST_MEDIA_TYPE,
        imageTag=tag,
    )["image"]
    assert image["imageId"]["imageDigest"] == manifest_digest, (
        f"PutImage computed {image['imageId']['imageDigest']!r} for a manifest whose sha256 is "
        f"{manifest_digest!r}"
    )

    # --- the OCI Distribution v2 handshake: an anonymous GET must be CHALLENGED, not served -----
    manifest_url = f"{base}/v2/{repo_path}/manifests/{tag}"
    challenge_status, challenge_headers, _ = _http(manifest_url)
    assert challenge_status == 401, (
        f"an unauthenticated GET of {manifest_url!r} answered {challenge_status!r}; the registry v2 "
        f"protocol requires a 401 challenge before any token exists"
    )
    www_auth = challenge_headers.get("Www-Authenticate", "")
    realm_match = _REALM_RE.search(www_auth)
    service_match = _SERVICE_RE.search(www_auth)
    assert realm_match and service_match, (
        f"the 401 carried no Bearer realm and service to fetch a token from: "
        f"Www-Authenticate={www_auth!r}"
    )
    realm = realm_match.group(1)

    # --- an ANONYMOUS pull token, from the realm the challenge named ----------------------------
    token_status, _, token_body = _http(
        f"{realm}?service={service_match.group(1)}&scope=repository:{repo_path}:pull"
    )
    assert token_status == 200, f"anonymous token exchange at {realm!r} answered {token_status!r}"
    token = json.loads(token_body)["token"]
    pull_headers = {"Authorization": f"Bearer {token}", "Accept": MANIFEST_MEDIA_TYPE}

    # --- the manifest, resolved BY TAG, must be the exact bytes that were pushed -----------------
    manifest_status, manifest_headers, manifest_body = _http(manifest_url, pull_headers)
    assert manifest_status == 200, (
        f"the anonymous manifest pull answered {manifest_status!r} with {manifest_body[:300]!r}"
    )
    assert manifest_body == manifest_str.encode(), (
        f"the registry served {manifest_body!r}, not the {len(manifest_str)}-byte manifest that was "
        f"pushed"
    )
    assert _sha256_digest(manifest_body) == manifest_digest, (
        f"the served manifest hashes to {_sha256_digest(manifest_body)!r}, not {manifest_digest!r}"
    )
    assert manifest_headers.get("Content-Type") == MANIFEST_MEDIA_TYPE, (
        f"Content-Type was {manifest_headers.get('Content-Type')!r}, not the manifest media type"
    )
    assert manifest_headers.get("Docker-Distribution-Api-Version") == "registry/2.0", (
        f"Docker-Distribution-Api-Version was "
        f"{manifest_headers.get('Docker-Distribution-Api-Version')!r}"
    )
    served = json.loads(manifest_body)
    assert [lay["digest"] for lay in served["layers"]] == [layer_digest], (
        f"the served manifest references {[lay['digest'] for lay in served['layers']]!r}, "
        f"not [{layer_digest!r}]"
    )
    assert served["config"]["digest"] == config_digest, f"{served['config']!r}"

    # --- the layer BLOB, byte-for-byte. Polled to an observable condition; exhaustion FAILS. -----
    blob_url = f"{base}/v2/{repo_path}/blobs/{layer_digest}"
    blob_headers = {"Authorization": f"Bearer {token}", "Accept": "*/*"}
    deadline = time.time() + _BLOB_BUDGET_S
    blob_status, blob_resp_headers, blob_body = _http(blob_url, blob_headers)
    while blob_status != 200 and time.time() < deadline:
        time.sleep(2.0)
        blob_status, blob_resp_headers, blob_body = _http(blob_url, blob_headers)
    assert blob_status == 200, (
        f"the layer blob was still unservable after {_BLOB_BUDGET_S}s: {blob_status!r} "
        f"{blob_body[:300]!r} -- the registry accepted the bytes and never served them"
    )
    assert blob_body == layer_bytes, (
        f"the registry served {len(blob_body)} bytes for {layer_digest!r}; "
        f"{len(layer_bytes)} were pushed"
    )
    assert _sha256_digest(blob_body) == layer_digest, (
        f"the pulled blob hashes to {_sha256_digest(blob_body)!r}, not {layer_digest!r}"
    )
    assert blob_resp_headers.get("Content-Length") == str(len(layer_bytes)), (
        f"Content-Length was {blob_resp_headers.get('Content-Length')!r}, "
        f"expected {len(layer_bytes)!r}"
    )

    # --- the config blob is stored under its own digest too, not folded into the manifest --------
    config_status, _, config_body = _http(
        f"{base}/v2/{repo_path}/blobs/{config_digest}", blob_headers
    )
    assert config_status == 200, f"the config blob answered {config_status!r} {config_body[:200]!r}"
    assert config_body == config_bytes, (
        f"the config blob came back as {config_body!r}, not the {len(config_bytes)} pushed bytes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
