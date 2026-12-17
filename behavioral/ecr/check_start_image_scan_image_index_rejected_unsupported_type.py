"""start-image-scan-image-index-rejected-unsupported-type."""
from __future__ import annotations

import hashlib
import io
import json
import tarfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-image-scan-image-index-rejected-unsupported-type"
GROUP = "image-scanning"
SERVICES = ["ecr"]

_OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
_OCI_INDEX = "application/vnd.oci.image.index.v1+json"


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


def _store_blob(ecr, repo: str, payload: bytes) -> dict:
    """Upload ``payload`` as one layer part and return its descriptor fields."""
    digest = "sha256:" + hashlib.sha256(payload).hexdigest()
    upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload_id, partFirstByte=0,
        partLastByte=len(payload) - 1, layerPartBlob=payload,
    )
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload_id, layerDigests=[digest])
    return {"digest": digest, "size": len(payload)}


def _push_single_platform_image(ecr, repo: str, text: str) -> tuple[str, str]:
    """Push a one-layer OCI image holding ``text``; return (manifest digest, manifest JSON)."""
    body = text.encode()
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        entry = tarfile.TarInfo(name="srv/greeting.txt")
        entry.size = len(body)
        tar.addfile(entry, io.BytesIO(body))
    layer_bytes = archive.getvalue()
    layer = _store_blob(ecr, repo, layer_bytes)
    image_config = {
        "architecture": "amd64",
        "os": "linux",
        "config": {"Cmd": ["/srv/greeting.txt"]},
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(layer_bytes).hexdigest()]},
    }
    config = _store_blob(ecr, repo, json.dumps(image_config, sort_keys=True).encode())
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": _OCI_MANIFEST,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", **config},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", **layer}],
    })
    put = ecr.put_image(
        repositoryName=repo, imageManifest=manifest, imageTag="amd64",
        imageManifestMediaType=_OCI_MANIFEST,
    )
    return put["image"]["imageId"]["imageDigest"], manifest


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartImageScan refuses an OCI image index with UnsupportedImageTypeException naming its
    media type and starts no scan for it, while the single-platform image it lists is scanned.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_StartImageScan.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-scanidx-").lower()
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=repo, force=True), "RepositoryNotFoundException"
    ))

    image_digest, manifest = _push_single_platform_image(ecr, repo, f"hello from {repo}\n")
    assert image_digest == "sha256:" + hashlib.sha256(manifest.encode()).hexdigest(), (
        f"the image digest {image_digest!r} is not the sha256 of the manifest that was pushed"
    )
    index = json.dumps({
        "schemaVersion": 2,
        "mediaType": _OCI_INDEX,
        "manifests": [{
            "mediaType": _OCI_MANIFEST,
            "digest": image_digest,
            "size": len(manifest.encode()),
            "platform": {"architecture": "amd64", "os": "linux"},
        }],
    })
    put_index = ecr.put_image(
        repositoryName=repo, imageManifest=index, imageTag="multiarch", imageManifestMediaType=_OCI_INDEX
    )
    index_digest = put_index["image"]["imageId"]["imageDigest"]
    assert index_digest == "sha256:" + hashlib.sha256(index.encode()).hexdigest(), (
        f"the index digest {index_digest!r} is not the sha256 of the manifest that was pushed"
    )

    # Positive control: the image the index lists is accepted for a scan.
    started = ecr.start_image_scan(repositoryName=repo, imageId={"imageDigest": image_digest})
    assert started["repositoryName"] == repo, f"scan started in {started['repositoryName']!r}, not {repo!r}"
    assert started["registryId"] == ctx.account, "the scan response names a registry other than the caller's"
    assert started["imageId"]["imageDigest"] == image_digest, (
        f"the scan was started for {started['imageId']!r}, not the pushed image"
    )
    scanned = ecr.describe_image_scan_findings(repositoryName=repo, imageId={"imageDigest": image_digest})
    assert scanned["imageId"]["imageDigest"] == image_digest, (
        f"scan findings name {scanned['imageId']!r}, not the image whose scan was started"
    )

    got = _refusal(lambda: ecr.start_image_scan(repositoryName=repo, imageId={"imageTag": "multiarch"}))
    assert got == (
        "UnsupportedImageTypeException",
        f"An artifact with media type '{_OCI_INDEX}' cannot be scanned. "
        "For more information, see the Amazon ECR documentation.",
    ), f"scanning the image index answered {got!r}"

    # The refusal started nothing: the index has no scan, and it is still stored unchanged.
    absent = _refusal(
        lambda: ecr.describe_image_scan_findings(repositoryName=repo, imageId={"imageDigest": index_digest})
    )
    assert absent == (
        "ScanNotFoundException",
        f"Image scan does not exist for the image with '{{imageDigest:'{index_digest}', imageTag:'null'}}' "
        f"in the repository with name '{repo}' in the registry with id '{ctx.account}'",
    ), f"reading the refused index's scan answered {absent!r}"
    described = ecr.describe_images(repositoryName=repo, imageIds=[{"imageTag": "multiarch"}])["imageDetails"]
    assert [d["imageDigest"] for d in described] == [index_digest], (
        f"the index tag resolves to {[d['imageDigest'] for d in described]!r}, not the pushed index"
    )
    assert described[0]["imageManifestMediaType"] == _OCI_INDEX, (
        f"the stored index reports media type {described[0].get('imageManifestMediaType')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
