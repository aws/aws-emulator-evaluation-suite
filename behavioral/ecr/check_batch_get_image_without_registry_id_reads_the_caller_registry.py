"""batch-get-image-without-registry-id-reads-the-caller-registry."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-image-without-registry-id-reads-the-caller-registry"
GROUP = "image-data-plane"
SERVICES = ["ecr"]

_MANIFEST_TYPE = "application/vnd.docker.distribution.manifest.v2+json"


def _drop_repository(ecr, name):
    def undo():
        try:
            ecr.delete_repository(repositoryName=name, force=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
                raise

    return undo


def _send_blob(ecr, repo, blob):
    """Upload ``blob`` through the layer-upload API in one part; return its sha256 digest."""
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload, partFirstByte=0,
        partLastByte=len(blob) - 1, layerPartBlob=blob,
    )
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return digest


def _publish(ecr, repo, tag, note):
    """Push a one-layer image whose only file holds ``note``; return the manifest text."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        body = note.encode()
        entry = tarfile.TarInfo("srv/note.txt")
        entry.size = len(body)
        tar.addfile(entry, io.BytesIO(body))
    layer_tar = raw.getvalue()
    layer = gzip.compress(layer_tar, mtime=0)
    config = json.dumps({
        "architecture": "amd64", "os": "linux", "config": {},
        "rootfs": {"type": "layers",
                   "diff_ids": ["sha256:" + hashlib.sha256(layer_tar).hexdigest()]},
    }).encode()
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": _MANIFEST_TYPE,
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": len(config), "digest": _send_blob(ecr, repo, config)},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": len(layer), "digest": _send_blob(ecr, repo, layer)}],
    })
    ecr.put_image(repositoryName=repo, imageManifest=manifest, imageTag=tag)
    return manifest


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """BatchGetImage with no registryId reads the caller's own registry: it returns the pushed
    manifest byte for byte under the caller's account, exactly as naming that registry does, and a
    tag never pushed lands in failures beside it.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_BatchGetImage.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-bgidefault-")
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_drop_repository(ecr, repo))

    manifest = _publish(ecr, repo, "live", ctx.unique_name("note-"))
    digest = "sha256:" + hashlib.sha256(manifest.encode()).hexdigest()
    wanted = [{"imageTag": "live"}, {"imageTag": "never-pushed"}]

    implicit = ecr.batch_get_image(repositoryName=repo, imageIds=wanted)
    explicit = ecr.batch_get_image(registryId=ctx.account, repositoryName=repo, imageIds=wanted)

    for label, answer in (("without registryId", implicit), ("with registryId", explicit)):
        images = answer["images"]
        assert len(images) == 1, f"{label}: expected one image, got {len(images)}: {images!r}"
        image = images[0]
        assert image["registryId"] == ctx.account, (
            f"{label}: the image came from a registry id of shape "
            f"{len(image['registryId'])} digits, not the caller's account"
        )
        assert image["repositoryName"] == repo, f"{label}: repositoryName {image['repositoryName']!r}"
        assert image["imageId"] == {"imageDigest": digest, "imageTag": "live"}, (
            f"{label}: imageId {image['imageId']!r}, expected the pushed digest under tag 'live'"
        )
        assert image["imageManifest"] == manifest, (
            f"{label}: the returned manifest differs from the pushed bytes: {image['imageManifest']!r}"
        )
        assert image["imageManifestMediaType"] == _MANIFEST_TYPE, (
            f"{label}: media type {image['imageManifestMediaType']!r}"
        )
        failures = [(f["imageId"], f["failureCode"], f["failureReason"]) for f in answer["failures"]]
        assert failures == [({"imageTag": "never-pushed"}, "ImageNotFound", "Requested image not found")], (
            f"{label}: failures were {failures!r}, expected only the unpushed tag as ImageNotFound"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
