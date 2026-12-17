"""put-image-members-read-back-by-describe-images."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import tarfile
import time

from behavioral_harness import tags

CHECK = "put-image-members-read-back-by-describe-images"
GROUP = "image-push"
SERVICES = ["ecr"]

_OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
_OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
_OCI_LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"


def _sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _layer() -> tuple[bytes, bytes]:
    """A one-file tar archive and its gzip form, both byte-stable across runs."""
    body = b"layer content written for this image\n"
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        entry = tarfile.TarInfo("srv/readme.txt")
        entry.size, entry.mtime, entry.mode = len(body), 0, 0o644
        tar.addfile(entry, io.BytesIO(body))
    plain = raw.getvalue()
    return plain, gzip.compress(plain, mtime=0)


def _store_blob(ecr, repo: str, blob: bytes) -> str:
    """Upload ``blob`` in one part and return the digest ECR committed it under."""
    digest = _sha256(blob)
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(blob) - 1, layerPartBlob=blob)
    done = ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    assert done["layerDigest"] == digest, (
        f"CompleteLayerUpload committed {done['layerDigest']!r}, expected {digest!r}"
    )
    return digest


def _described(ecr, repo: str, image_id: dict, budget_s: float = 60.0) -> dict:
    """DescribeImages for one image id, polled until the push is visible."""
    deadline = time.monotonic() + budget_s
    while True:
        found = ecr.describe_images(repositoryName=repo, imageIds=[image_id])["imageDetails"]
        if found:
            return found[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"DescribeImages never listed {image_id!r} within {budget_s}s")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutImage given a manifest with no mediaType, its media type, a tag and the locally computed
    digest stores the image so DescribeImages and BatchGetImage return each of those members as sent.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_PutImage.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-putimg-").lower()
    made = ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda r=repo: ecr.delete_repository(repositoryName=r, force=True))
    assert made["repository"]["repositoryName"] == repo, f"created {made['repository']!r}"

    plain, packed = _layer()
    layer_digest = _store_blob(ecr, repo, packed)
    config = json.dumps(
        {"architecture": "amd64", "os": "linux", "config": {},
         "rootfs": {"type": "layers", "diff_ids": [_sha256(plain)]}},
        separators=(",", ":"), sort_keys=True,
    ).encode()
    config_digest = _store_blob(ecr, repo, config)
    # No top-level mediaType: the request member imageManifestMediaType has to carry it.
    manifest = json.dumps(
        {"schemaVersion": 2,
         "config": {"mediaType": _OCI_CONFIG, "digest": config_digest, "size": len(config)},
         "layers": [{"mediaType": _OCI_LAYER, "digest": layer_digest, "size": len(packed)}]},
        separators=(",", ":"),
    )
    digest = _sha256(manifest.encode())
    tag = "release-1"

    put = ecr.put_image(repositoryName=repo, imageManifest=manifest, imageTag=tag,
                        imageManifestMediaType=_OCI_MANIFEST, imageDigest=digest)["image"]
    assert put["imageId"] == {"imageDigest": digest, "imageTag": tag}, (
        f"PutImage answered imageId {put['imageId']!r}, expected digest {digest!r} and tag {tag!r}"
    )

    detail = _described(ecr, repo, {"imageDigest": digest})
    assert re.fullmatch(r"[0-9]{12}", detail["registryId"]) and detail["registryId"] == ctx.account, (
        f"DescribeImages registryId is {detail['registryId']!r}, expected the caller's account"
    )
    got = {k: detail.get(k) for k in ("imageDigest", "imageManifestMediaType", "repositoryName",
                                      "imageTags", "artifactMediaType")}
    want = {"imageDigest": digest, "imageManifestMediaType": _OCI_MANIFEST, "repositoryName": repo,
            "imageTags": [tag], "artifactMediaType": _OCI_CONFIG}
    assert got == want, f"DescribeImages returned {got!r}, expected {want!r}"

    by_tag = _described(ecr, repo, {"imageTag": tag})
    assert by_tag["imageDigest"] == digest, (
        f"DescribeImages by tag {tag!r} gave digest {by_tag['imageDigest']!r}, expected {digest!r}"
    )

    fetched = ecr.batch_get_image(repositoryName=repo, imageIds=[{"imageDigest": digest}],
                                  acceptedMediaTypes=[_OCI_MANIFEST])
    assert fetched["failures"] == [], f"BatchGetImage reported failures {fetched['failures']!r}"
    images = fetched["images"]
    assert len(images) == 1, f"BatchGetImage returned {len(images)} images, expected 1"
    assert images[0]["imageId"]["imageDigest"] == digest, (
        f"BatchGetImage imageId digest is {images[0]['imageId'].get('imageDigest')!r}, expected {digest!r}"
    )
    assert images[0]["imageManifest"] == manifest, (
        f"BatchGetImage manifest differs from the bytes pushed: {images[0]['imageManifest'][:200]!r}"
    )
    assert images[0]["imageManifestMediaType"] == _OCI_MANIFEST, (
        f"BatchGetImage media type is {images[0]['imageManifestMediaType']!r}, expected {_OCI_MANIFEST!r}"
    )

    by_tag_get = ecr.batch_get_image(repositoryName=repo, imageIds=[{"imageTag": tag}],
                                     acceptedMediaTypes=[_OCI_MANIFEST])
    assert by_tag_get["failures"] == [], f"BatchGetImage by tag reported failures {by_tag_get['failures']!r}"
    tagged = by_tag_get["images"]
    assert len(tagged) == 1, f"BatchGetImage by tag returned {len(tagged)} images, expected 1"
    assert tagged[0]["imageId"] == {"imageDigest": digest, "imageTag": tag}, (
        f"BatchGetImage by tag answered imageId {tagged[0]['imageId']!r}, expected digest {digest!r} and tag {tag!r}"
    )
    assert tagged[0]["imageManifest"] == manifest, (
        f"BatchGetImage by tag manifest differs from the bytes pushed: {tagged[0]['imageManifest'][:200]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
