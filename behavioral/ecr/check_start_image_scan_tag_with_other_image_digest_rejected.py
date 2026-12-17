"""start-image-scan-tag-with-other-image-digest-rejected."""
from __future__ import annotations

import hashlib
import io
import json
import tarfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-image-scan-tag-with-other-image-digest-rejected"
GROUP = "image-scanning"
SERVICES = ["ecr"]

_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
_MISMATCH = "Invalid parameter failed to satisfy constraint: 'Given tag does not map to the given digest'"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _blob(ecr, repo: str, payload: bytes) -> dict:
    digest = "sha256:" + hashlib.sha256(payload).hexdigest()
    upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload_id, partFirstByte=0,
        partLastByte=len(payload) - 1, layerPartBlob=payload,
    )
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload_id, layerDigests=[digest])
    return {"digest": digest, "size": len(payload)}


def _image_manifest(ecr, repo: str, release_note: str) -> str:
    """Upload a one-file layer and its config; return the OCI manifest JSON that names them."""
    note = release_note.encode()
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w") as tar:
        member = tarfile.TarInfo(name="opt/app/RELEASE")
        member.size = len(note)
        tar.addfile(member, io.BytesIO(note))
    layer_bytes = packed.getvalue()
    layer = _blob(ecr, repo, layer_bytes)
    config = _blob(ecr, repo, json.dumps({
        "architecture": "arm64",
        "os": "linux",
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(layer_bytes).hexdigest()]},
    }).encode())
    return json.dumps({
        "schemaVersion": 2,
        "mediaType": _MEDIA_TYPE,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", **config},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", **layer}],
    })


def _tag(ecr, repo: str, manifest: str, tag: str) -> str:
    put = ecr.put_image(repositoryName=repo, imageManifest=manifest, imageTag=tag, imageManifestMediaType=_MEDIA_TYPE)
    return put["image"]["imageId"]["imageDigest"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartImageScan given a tag and the digest of a different image is refused with
    InvalidParameterException and scans neither; once the tag is moved to that image, it scans.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/manual-scan.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-scanpair-").lower()
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=repo, force=True), "RepositoryNotFoundException"
    ))

    stable_manifest = _image_manifest(ecr, repo, f"stable build of {repo}\n")
    stable = _tag(ecr, repo, stable_manifest, "stable")
    canary_manifest = _image_manifest(ecr, repo, f"canary build of {repo}\n")
    canary = _tag(ecr, repo, canary_manifest, "canary")
    for name, digest, manifest in (("stable", stable, stable_manifest), ("canary", canary, canary_manifest)):
        assert digest == "sha256:" + hashlib.sha256(manifest.encode()).hexdigest(), (
            f"the {name} digest {digest!r} is not the sha256 of the manifest that was pushed"
        )
    assert stable != canary, "two images with different layers were stored under one digest"

    pair = {"imageTag": "stable", "imageDigest": canary}
    got = _refusal(lambda: ecr.start_image_scan(repositoryName=repo, imageId=pair))
    assert got == ("InvalidParameterException", _MISMATCH), f"a tag with another image's digest answered {got!r}"

    # Neither the tag's own image nor the image whose digest was named has a scan.
    for name, digest in (("stable", stable), ("canary", canary)):
        absent = _refusal(
            lambda named=digest: ecr.describe_image_scan_findings(repositoryName=repo, imageId={"imageDigest": named})
        )
        assert absent == (
            "ScanNotFoundException",
            f"Image scan does not exist for the image with '{{imageDigest:'{digest}', imageTag:'null'}}' "
            f"in the repository with name '{repo}' in the registry with id '{ctx.account}'",
        ), f"reading the {name} image's scan after the refusal answered {absent!r}"

    # Positive control: a tag together with the digest it points at is accepted.
    started = ecr.start_image_scan(repositoryName=repo, imageId={"imageTag": "stable", "imageDigest": stable})
    assert started["imageId"]["imageDigest"] == stable, (
        f"a scan of tag 'stable' started for {started['imageId']!r}, not the image the tag names"
    )

    # Move the tag onto the canary image; the identical request now names a consistent pair.
    assert _tag(ecr, repo, canary_manifest, "stable") == canary, "retagging the canary manifest changed its digest"
    moved = ecr.describe_images(repositoryName=repo, imageIds=[{"imageTag": "stable"}])["imageDetails"]
    assert [d["imageDigest"] for d in moved] == [canary], (
        f"tag 'stable' resolves to {[d['imageDigest'] for d in moved]!r} after the move, not the canary image"
    )
    rescanned = ecr.start_image_scan(repositoryName=repo, imageId=pair)
    assert rescanned["imageId"]["imageDigest"] == canary, (
        f"the scan after the tag move started for {rescanned['imageId']!r}, not the canary image"
    )
    found = ecr.describe_image_scan_findings(repositoryName=repo, imageId={"imageDigest": canary})
    assert found["imageId"]["imageDigest"] == canary, (
        f"scan findings after the tag move name {found['imageId']!r}, not the canary image"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
