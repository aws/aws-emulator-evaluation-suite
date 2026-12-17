"""batch-delete-image-stops-resolving-on-the-anonymous-pull-path."""
from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.request

from behavioral_harness import tags

CHECK = "batch-delete-image-stops-resolving-on-the-anonymous-pull-path"
GROUP = "registry-data-plane"
SERVICES = ["ecr-public"]

# After BatchDeleteImage removes an image's only tag, the anonymous pull path stops resolving the
# manifest by tag and by digest. The public read path is cache-fronted, so removal is polled to a
# deadline, and an undeleted twin in the same repository must keep serving its exact bytes.

OCI_MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
OCI_CONFIG_MEDIA_TYPE = "application/vnd.oci.image.config.v1+json"
OCI_LAYER_MEDIA_TYPE = "application/vnd.oci.image.layer.v1.tar+gzip"

_RESOLVE_BUDGET_S = 60.0
_RESOLVE_INTERVAL_S = 2.0
_DESCRIBE_BUDGET_S = 60.0
_DESCRIBE_INTERVAL_S = 2.0
_DELETE_CONVERGE_BUDGET_S = 240.0
_DELETE_CONVERGE_INTERVAL_S = 5.0


# NOTE: every byte pushed here is synthetic and meaningless. An ECR Public repository is
# world-visible on gallery.ecr.aws for as long as it exists, so nothing real may be pushed.


def _poll_until(probe, predicate, *, timeout_s, interval_s, description):
    """Bounded retry that RAISES on exhaustion -- never returns its last value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(
        f"{description} was not observed within {timeout_s}s; last read was {last!r}"
    )


def _ecr_public(ctx):
    """ECR Public's control plane is served ONLY from us-east-1 -- elsewhere every operation
    answers `UnsupportedCommandException: <Op> command is only supported in us-east-1.` The region
    literal is legitimate for exactly that reason, pinned
    through ctx.client(..., region=) so an emulator run still reaches the emulator's endpoint."""
    return ctx.client("ecr-public", region="us-east-1")


def _create_repository(ctx, ecr, name=None, **kwargs):
    name = name or ctx.unique_name("sim2real-behav-ecrpub-del-")
    resp = ecr.create_repository(repositoryName=name, **kwargs)
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=name, force=True))
    return name, resp


def _primary_alias(registry) -> str:
    primary = [a for a in registry["aliases"] if a.get("primaryRegistryAlias")]
    assert len(primary) == 1, (
        f"expected exactly one primaryRegistryAlias, got {registry['aliases']!r}"
    )
    return primary[0]["name"]


def _registry_base(ctx, registry) -> str:
    """The base URL serving the OCI Distribution v2 protocol: the host in the registry's own
    registryUri, on the target."""
    return ctx.endpoint_url(registry["registryUri"].split("/", 1)[0]).rstrip("/")


def _http(url, headers=None):
    """A bare GET returning (status, headers, body). No AWS credentials are ever attached: the
    read path under test is the ANONYMOUS one."""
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


def _anon_token(base, repo_path) -> str:
    status, _, body = _http(
        _token_url(base, f"repository:{repo_path}:pull")
    )
    assert status == 200, f"the anonymous token exchange answered {status!r} {body[:200]!r}"
    return json.loads(body)["token"]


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


def _push_image(ecr, repo, tag, salt):
    """Upload a config + layer and register a manifest under `tag`. Returns (manifest, digest)."""
    config_bytes = json.dumps(
        {"architecture": "amd64", "os": "linux", "repo": repo, "salt": salt},
        separators=(",", ":"),
    ).encode()
    layer_bytes = f"sim2real-del-{salt}-".encode() + repo.encode() + bytes(range(64))
    config_digest = _upload_blob(ecr, repo, config_bytes)
    layer_digest = _upload_blob(ecr, repo, layer_bytes)
    manifest = json.dumps(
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
    digest = _sha256_digest(manifest.encode())
    stored = ecr.put_image(
        repositoryName=repo,
        imageManifest=manifest,
        imageManifestMediaType=OCI_MANIFEST_MEDIA_TYPE,
        imageTag=tag,
    )["image"]
    assert stored["imageId"]["imageDigest"] == digest, (
        f"PutImage computed {stored['imageId']['imageDigest']!r} for a manifest whose sha256 is "
        f"{digest!r}"
    )
    return manifest, digest


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A control-plane BatchDeleteImage really takes the image off the anonymous pull path, while
    an undeleted twin pushed in the same instant keeps serving its exact bytes."""
    ecr = _ecr_public(ctx)
    registry = ecr.describe_registries()["registries"][0]
    alias = _primary_alias(registry)
    name, _ = _create_repository(ctx, ecr)
    repo_path = f"{alias}/{name}"
    base = _registry_base(ctx, registry)
    token = _anon_token(base, repo_path)
    accept = {"Authorization": f"Bearer {token}", "Accept": OCI_MANIFEST_MEDIA_TYPE}

    # --- two images in the same repository, pushed in the same instant --------------------------
    # `kept` is the TWIN CONTROL GROUP: identical wiring, identical protocol,
    # untouched by the mutation. It is what separates "the delete worked" from "the read path went
    # dark" and from "this registry 404s everything after any delete".
    doomed_manifest, doomed_digest = _push_image(ecr, name, "doomed", "doomed")
    kept_manifest, kept_digest = _push_image(ecr, name, "kept", "kept")
    assert doomed_digest != kept_digest, (
        "the two images must be distinct manifests for the twin control to mean anything"
    )

    doomed_tag_url = f"{base}/v2/{repo_path}/manifests/doomed"
    doomed_digest_url = f"{base}/v2/{repo_path}/manifests/{doomed_digest}"
    kept_tag_url = f"{base}/v2/{repo_path}/manifests/kept"

    # --- BASELINE, before the mutation: both resolve to their exact bytes ------------------------
    # Established first so the post-delete 404 cannot pass by being "not ready yet" -- the tag is
    # PROVEN to resolve before anything is broken. Only the manifest path is used as the barrier
    # (it answers within about a second of PutImage); the slower blob path is not
    # needed to establish that the image is being served.
    baseline_doomed = _poll_until(
        lambda: _http(doomed_tag_url, accept),
        lambda triple: triple[0] == 200,
        timeout_s=_RESOLVE_BUDGET_S,
        interval_s=_RESOLVE_INTERVAL_S,
        description=f"anonymous GET {doomed_tag_url} answering 200 before the delete",
    )
    assert baseline_doomed[2] == doomed_manifest.encode(), (
        f"the baseline pull of 'doomed' served {baseline_doomed[2][:200]!r}, not the "
        f"{len(doomed_manifest)} bytes that were pushed"
    )
    baseline_kept = _poll_until(
        lambda: _http(kept_tag_url, accept),
        lambda triple: triple[0] == 200,
        timeout_s=_RESOLVE_BUDGET_S,
        interval_s=_RESOLVE_INTERVAL_S,
        description=f"anonymous GET {kept_tag_url} answering 200 before the delete",
    )
    assert baseline_kept[2] == kept_manifest.encode(), (
        f"the baseline pull of 'kept' served {baseline_kept[2][:200]!r}, not the "
        f"{len(kept_manifest)} bytes that were pushed"
    )
    baseline_by_digest_status, _, _ = _http(doomed_digest_url, accept)
    assert baseline_by_digest_status == 200, (
        f"'doomed' was not resolvable by digest before the delete ({baseline_by_digest_status!r}), "
        f"so the by-digest 404 assertion below would prove nothing"
    )

    # --- the mutation: remove 'doomed' by tag. It is that image's ONLY tag. ---------------------
    deleted = ecr.batch_delete_image(
        repositoryName=name, imageIds=[{"imageTag": "doomed"}]
    )
    assert deleted.get("failures") == [], (
        f"BatchDeleteImage of the tag 'doomed' reported failures {deleted.get('failures')!r}"
    )
    echoed = deleted["imageIds"]
    assert len(echoed) == 1, (
        f"BatchDeleteImage echoed {len(echoed)} imageIds for one requested tag: {echoed!r}"
    )
    assert echoed[0].get("imageTag") == "doomed", (
        f"BatchDeleteImage echoed imageTag {echoed[0].get('imageTag')!r}, expected 'doomed'"
    )
    assert echoed[0].get("imageDigest") == doomed_digest, (
        f"BatchDeleteImage echoed imageDigest {echoed[0].get('imageDigest')!r} for the tag "
        f"'doomed', expected {doomed_digest!r} -- the digest it resolved the tag to must be the "
        f"one that was pushed"
    )

    # --- the control plane agrees the manifest is gone, not merely untagged -------------------------
    remaining = _poll_until(
        lambda: {d["imageDigest"] for d in ecr.describe_images(repositoryName=name)[
            "imageDetails"
        ]},
        lambda got: doomed_digest not in got,
        timeout_s=_DESCRIBE_BUDGET_S,
        interval_s=_DESCRIBE_INTERVAL_S,
        description=f"DescribeImages no longer reporting {doomed_digest}",
    )
    assert kept_digest in remaining, (
        f"the undeleted twin {kept_digest} disappeared too: DescribeImages reports "
        f"{sorted(remaining)}"
    )
    control_tags = {
        t["imageTag"] for t in ecr.describe_image_tags(repositoryName=name)["imageTagDetails"]
    }
    assert control_tags == {"kept"}, (
        f"DescribeImageTags lists {sorted(control_tags)} after deleting 'doomed', expected "
        f"exactly {{'kept'}}"
    )

    # --- the ANONYMOUS pull path converges to 404 -----------------------------------------------
    gone = _poll_until(
        lambda: _http(doomed_tag_url, accept),
        lambda triple: triple[0] == 404,
        timeout_s=_DELETE_CONVERGE_BUDGET_S,
        interval_s=_DELETE_CONVERGE_INTERVAL_S,
        description=(
            f"anonymous GET {doomed_tag_url} converging to 404 after BatchDeleteImage -- a "
            f"registry that keeps serving a deleted tag is the defect this check exists to catch"
        ),
    )
    gone_codes = [e["code"] for e in json.loads(gone[2])["errors"]]
    assert gone_codes == ["MANIFEST_UNKNOWN"], (
        f"the 404 for the deleted tag carried {gone_codes!r}, expected ['MANIFEST_UNKNOWN']"
    )

    # --- and by DIGEST too -- the manifest went, not just its tag -------------------------------
    by_digest_gone = _poll_until(
        lambda: _http(doomed_digest_url, accept),
        lambda triple: triple[0] == 404,
        timeout_s=_DELETE_CONVERGE_BUDGET_S,
        interval_s=_DELETE_CONVERGE_INTERVAL_S,
        description=(
            f"anonymous GET {doomed_digest_url} converging to 404 -- deleting an image's only tag "
            f"deletes the image"
        ),
    )
    assert by_digest_gone[0] == 404, (
        f"the deleted manifest still resolves by digest: {by_digest_gone[0]!r}"
    )

    # --- the twin control still serves, in the same instant, on the same wiring -----------------
    after_kept = _http(kept_tag_url, accept)
    assert after_kept[0] == 200, (
        f"the undeleted twin 'kept' answered {after_kept[0]!r} after the delete "
        f"({after_kept[2][:200]!r}); the read path went dark rather than the one image being "
        f"removed"
    )
    assert after_kept[2] == kept_manifest.encode(), (
        f"the undeleted twin served {after_kept[2][:200]!r} after the delete, not the "
        f"{len(kept_manifest)} bytes that were pushed"
    )
    assert _sha256_digest(after_kept[2]) == kept_digest, (
        f"the twin's served bytes hash to {_sha256_digest(after_kept[2])!r}, not {kept_digest!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
