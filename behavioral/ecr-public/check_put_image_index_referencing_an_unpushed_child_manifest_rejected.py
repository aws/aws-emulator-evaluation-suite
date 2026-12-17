"""put-image-index-referencing-an-unpushed-child-manifest-rejected."""
from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.request

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "put-image-index-referencing-an-unpushed-child-manifest-rejected"
GROUP = "error-semantics"
SERVICES = ["ecr-public"]

# PutImage of an OCI image index naming a child manifest that was never registered is refused with
# ReferencedImagesNotFoundException, distinct from the LayersNotFoundException a manifest with a
# missing layer gets; registering the child makes the identical index succeed, and the refused index
# is never served on the pull path.

OCI_MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
OCI_INDEX_MEDIA_TYPE = "application/vnd.oci.image.index.v1+json"
OCI_CONFIG_MEDIA_TYPE = "application/vnd.oci.image.config.v1+json"
OCI_LAYER_MEDIA_TYPE = "application/vnd.oci.image.layer.v1.tar+gzip"

_DESCRIBE_BUDGET_S = 60.0
_DESCRIBE_INTERVAL_S = 2.0
# The manifest read path is fast (GET /manifests/<tag> answers 200 within about a second of
# PutImage), so the 404 probe below needs no long budget -- but it is still polled
# rather than read once, because a 404 that is merely "not yet" would otherwise pass for "never
# stored". The assertion is that the 404 HOLDS for the whole window; exhaustion is SUCCESS here,
# and any 200 inside it FAILS immediately.
_ABSENCE_HOLD_S = 20.0
_ABSENCE_INTERVAL_S = 2.0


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


def _error_code(fn, *, what: str):
    """Call fn(); return the ClientError (code, message). An unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"{what} succeeded; it must have been refused")


def _ecr_public(ctx):
    """ECR Public's control plane is served ONLY from us-east-1 -- elsewhere every operation
    answers `UnsupportedCommandException: <Op> command is only supported in us-east-1.` The region
    literal is legitimate for exactly that reason, pinned
    through ctx.client(..., region=) so an emulator run still reaches the emulator's endpoint."""
    return ctx.client("ecr-public", region="us-east-1")


def _create_repository(ctx, ecr, name=None, **kwargs):
    name = name or ctx.unique_name("sim2real-behav-ecrpub-refidx-")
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
    """An anonymous pull-scoped bearer, the way a container client's credential-free pull gets one.
    No AWS credentials are attached: ECR Public's read path is world-readable."""
    status, _, body = _http(
        _token_url(base, f"repository:{repo_path}:pull")
    )
    assert status == 200, f"the anonymous token exchange answered {status!r} {body[:200]!r}"
    return {"Authorization": f"Bearer {json.loads(body)['token']}", "Accept": accept}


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


def _describe_all_images(ecr, repository_name):
    details = []
    for page in ecr.get_paginator("describe_images").paginate(repositoryName=repository_name):
        details.extend(page["imageDetails"])
    return details


def _child_manifest(config_digest, config_size, layer_digest, layer_size) -> str:
    return json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST_MEDIA_TYPE,
            "config": {
                "mediaType": OCI_CONFIG_MEDIA_TYPE,
                "size": config_size,
                "digest": config_digest,
            },
            "layers": [
                {"mediaType": OCI_LAYER_MEDIA_TYPE, "size": layer_size, "digest": layer_digest}
            ],
        },
        separators=(",", ":"),
    )


def _index_manifest(entries) -> str:
    """entries: [(digest, manifest_byte_len, arch)]"""
    return json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": OCI_INDEX_MEDIA_TYPE,
            "manifests": [
                {
                    "mediaType": OCI_MANIFEST_MEDIA_TYPE,
                    "size": size,
                    "digest": digest,
                    "platform": {"architecture": arch, "os": "linux"},
                }
                for digest, size, arch in entries
            ],
        },
        separators=(",", ":"),
    )


def _build_child(ecr, repo, arch, salt):
    """Upload a child's config and layer blobs and return its manifest text + digest, WITHOUT
    registering the manifest. Returns (manifest_str, digest)."""
    config_bytes = json.dumps(
        {"architecture": arch, "os": "linux", "repo": repo, "salt": salt}, separators=(",", ":")
    ).encode()
    layer_bytes = f"sim2real-refidx-{arch}-{salt}-".encode() + bytes(range(64))
    config_digest = _upload_blob(ecr, repo, config_bytes)
    layer_digest = _upload_blob(ecr, repo, layer_bytes)
    manifest = _child_manifest(
        config_digest, len(config_bytes), layer_digest, len(layer_bytes)
    )
    return manifest, _sha256_digest(manifest.encode())


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """An image index naming an unregistered child manifest is refused ReferencedImagesNotFoundException
    with the exact message, stores and serves nothing, and succeeds once the child is pushed; a
    manifest naming a missing layer gets the different LayersNotFoundException."""
    ecr = _ecr_public(ctx)
    registry = ecr.describe_registries()["registries"][0]
    alias = _primary_alias(registry)
    name, _ = _create_repository(ctx, ecr)
    repo_path = f"{alias}/{name}"
    base = _registry_base(ctx, registry)

    # --- BEAT 1: positive control. An index over two REGISTERED children is accepted. -----------
    good_children = []
    for arch in ("amd64", "arm64"):
        manifest, digest = _build_child(ecr, name, arch, "good")
        pushed = ecr.put_image(
            repositoryName=name,
            imageManifest=manifest,
            imageManifestMediaType=OCI_MANIFEST_MEDIA_TYPE,
            imageDigest=digest,
        )["image"]
        assert pushed["imageId"]["imageDigest"] == digest, (
            f"the {arch} control child was stored as {pushed['imageId']['imageDigest']!r}, "
            f"expected {digest!r}"
        )
        good_children.append((digest, len(manifest.encode()), arch))

    good_index = _index_manifest(good_children)
    good_index_digest = _sha256_digest(good_index.encode())
    pushed_index = ecr.put_image(
        repositoryName=name,
        imageManifest=good_index,
        imageManifestMediaType=OCI_INDEX_MEDIA_TYPE,
        imageTag="control-index",
    )["image"]
    assert pushed_index["imageId"]["imageDigest"] == good_index_digest, (
        f"the control index was stored as {pushed_index['imageId']['imageDigest']!r}, "
        f"expected {good_index_digest!r}"
    )
    _poll_until(
        lambda: {d["imageDigest"] for d in _describe_all_images(ecr, name)},
        lambda got: good_index_digest in got,
        timeout_s=_DESCRIBE_BUDGET_S,
        interval_s=_DESCRIBE_INTERVAL_S,
        description=f"DescribeImages reporting the control index {good_index_digest}",
    )

    # --- BEAT 2: break EXACTLY ONE thing -------------------------------------------------------
    # Child C's config and layer blobs ARE uploaded; only its MANIFEST is left unregistered. So the
    # index below is byte-identical to one that would be valid the moment C is registered, and the
    # single broken thing is restorable -- which is what makes the restore beat meaningful.
    orphan_manifest, orphan_digest = _build_child(ecr, name, "ppc64le", "orphan")
    bad_entries = [good_children[0], (orphan_digest, len(orphan_manifest.encode()), "ppc64le")]
    bad_index = _index_manifest(bad_entries)
    bad_index_digest = _sha256_digest(bad_index.encode())
    assert bad_index_digest != good_index_digest, (
        "the broken index must be a different document from the control index"
    )

    def _push_bad_index():
        return ecr.put_image(
            repositoryName=name,
            imageManifest=bad_index,
            imageManifestMediaType=OCI_INDEX_MEDIA_TYPE,
            imageTag="orphan-index",
        )

    ref_code, ref_code_msg = _error_code(
        _push_bad_index,
        what=(
            f"PutImage of an index referencing the unregistered child manifest {orphan_digest}"
        ),
    )
    assert ref_code == "ReferencedImagesNotFoundException", (
        f"an index referencing an unregistered child manifest was refused {ref_code!r}; the "
        f"Smithy model documents ReferencedImagesNotFoundException for exactly this "
        f"('The manifest list is referencing an image that doesn't exist')"
    )
    expected_ref_code_msg = f"Images with digests '[{orphan_digest}]' required for pushing image into repository with name '{name}' in the registry with id '{ctx.account}' do not exist"
    assert ref_code_msg == expected_ref_code_msg, f"expected message {expected_ref_code_msg!r}, got {ref_code_msg!r}"

    # --- BEAT 3: the effect is ABSENT, read independently at both doors -------------------------
    described = {d["imageDigest"]: d for d in _describe_all_images(ecr, name)}
    assert bad_index_digest not in described, (
        f"the refused index is present in DescribeImages as {described.get(bad_index_digest)!r}"
    )
    assert orphan_digest not in described, (
        f"the unregistered child manifest {orphan_digest} appeared in DescribeImages as "
        f"{described.get(orphan_digest)!r}; the refused PutImage must not have registered it"
    )
    tag_set = {t["imageTag"] for t in ecr.describe_image_tags(repositoryName=name)[
        "imageTagDetails"
    ]}
    assert "orphan-index" not in tag_set, (
        f"the refused PutImage minted its tag anyway: DescribeImageTags lists {sorted(tag_set)}"
    )

    # And the public read path does not serve it either -- the 404 must HOLD for the window,
    # so a 200 at any point fails immediately. This is not a wait for something to appear; it is a
    # bounded confirmation that nothing appears, on the same wiring that served the control index
    # (checked first, immediately below, so "everything 404s" cannot pass this leg).
    manifest_accept = f"{OCI_INDEX_MEDIA_TYPE},{OCI_MANIFEST_MEDIA_TYPE}"
    control_status, _, control_body = _http(
        f"{base}/v2/{repo_path}/manifests/{good_index_digest}",
        _anon_headers(base, repo_path, manifest_accept),
    )
    assert control_status == 200, (
        f"the ACCEPTED index is not anonymously pullable ({control_status!r} "
        f"{control_body[:200]!r}), so the 404 assertion below would prove nothing"
    )
    deadline = time.monotonic() + _ABSENCE_HOLD_S
    checks = 0
    while time.monotonic() < deadline:
        status, _, body = _http(
            f"{base}/v2/{repo_path}/manifests/{bad_index_digest}",
            _anon_headers(base, repo_path, manifest_accept),
        )
        checks += 1
        assert status == 404, (
            f"the refused index answered {status!r} on the public read path after {checks} "
            f"probes: {body[:300]!r} -- a refused PutImage must store nothing"
        )
        codes = [e["code"] for e in json.loads(body)["errors"]]
        assert codes == ["MANIFEST_UNKNOWN"], (
            f"the 404 for the refused index carried {codes!r}, expected ['MANIFEST_UNKNOWN']"
        )
        time.sleep(_ABSENCE_INTERVAL_S)
    assert checks >= 2, (
        f"the absence window ran only {checks} probes in {_ABSENCE_HOLD_S}s; it must sample more "
        f"than once for the hold to mean anything"
    )

    # --- BEAT 4: RESTORE. Register the missing child and nothing else. --------------------------
    restored = ecr.put_image(
        repositoryName=name,
        imageManifest=orphan_manifest,
        imageManifestMediaType=OCI_MANIFEST_MEDIA_TYPE,
        imageDigest=orphan_digest,
    )["image"]
    assert restored["imageId"]["imageDigest"] == orphan_digest, (
        f"the restored child was stored as {restored['imageId']['imageDigest']!r}, "
        f"expected {orphan_digest!r}"
    )

    # --- BEAT 5: the IDENTICAL call now succeeds ------------------------------------------------
    now_ok = _push_bad_index()["image"]
    assert now_ok["imageId"]["imageDigest"] == bad_index_digest, (
        f"after registering the child, the identical index PutImage stored "
        f"{now_ok['imageId']['imageDigest']!r}, expected {bad_index_digest!r}"
    )
    final = _poll_until(
        lambda: {d["imageDigest"] for d in _describe_all_images(ecr, name)},
        lambda got: {bad_index_digest, orphan_digest} <= got,
        timeout_s=_DESCRIBE_BUDGET_S,
        interval_s=_DESCRIBE_INTERVAL_S,
        description=(
            f"DescribeImages reporting the restored index {bad_index_digest} and its child "
            f"{orphan_digest}"
        ),
    )
    assert good_index_digest in final, (
        f"the control index vanished during the restore: DescribeImages reports {sorted(final)}"
    )

    # --- BEAT 6: a DIFFERENT missing thing gets a DIFFERENT code --------------------------------
    # A manifest whose LAYER blob was never uploaded. If the target collapses "something the
    # manifest references is missing" into one error, this is where it shows.
    ghost_layer = b"sim2real-refidx-never-uploaded-" + name.encode()
    ghost_layer_digest = _sha256_digest(ghost_layer)
    ghost_config = json.dumps(
        {"architecture": "s390x", "os": "linux", "repo": name}, separators=(",", ":")
    ).encode()
    ghost_config_digest = _upload_blob(ecr, name, ghost_config)
    ghost_manifest = _child_manifest(
        ghost_config_digest, len(ghost_config), ghost_layer_digest, len(ghost_layer)
    )
    layer_code, layer_code_msg = _error_code(
        lambda: ecr.put_image(
            repositoryName=name,
            imageManifest=ghost_manifest,
            imageManifestMediaType=OCI_MANIFEST_MEDIA_TYPE,
            imageDigest=_sha256_digest(ghost_manifest.encode()),
        ),
        what=f"PutImage of a manifest whose layer blob {ghost_layer_digest} was never uploaded",
    )
    assert layer_code == "LayersNotFoundException", (
        f"a manifest with an unuploaded layer was refused {layer_code!r}, expected "
        f"LayersNotFoundException"
    )
    expected_layer_code_msg = f"Layers with digests '[{ghost_layer_digest}]' required for pushing image into repository with name '{name}' in the registry with id '{ctx.account}' do not exist"
    assert layer_code_msg == expected_layer_code_msg, f"expected message {expected_layer_code_msg!r}, got {layer_code_msg!r}"
    assert layer_code != ref_code, (
        f"a missing LAYER blob and a missing CHILD MANIFEST were both refused {ref_code!r}; ECR "
        f"Public models them as two distinct errors and a client cannot tell which to fix from "
        f"one code"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
