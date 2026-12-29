"""batch-delete-image-tag-paired-with-another-images-digest-rejected."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-image-tag-paired-with-another-images-digest-rejected"
GROUP = "image-deletion"
SERVICES = ["ecr"]

_MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
_MISMATCH_REASON = "Invalid request parameters: given tag does not map to the given digest"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _store_blob(ecr, repo: str, data: bytes) -> str:
    """Upload ``data`` as one layer part and return its digest."""
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(data) - 1, layerPartBlob=data)
    done = ecr.complete_layer_upload(repositoryName=repo, uploadId=upload,
                                     layerDigests=[_digest(data)])
    return done["layerDigest"]


def _push(ecr, repo: str, label: str, tag: str) -> str:
    """Push a one-layer OCI image whose content names ``label``; return its manifest digest."""
    config = json.dumps({"architecture": "amd64", "os": "linux", "label": label,
                         "rootfs": {"type": "layers", "diff_ids": []}}).encode()
    layer = f"content for {label}\n".encode() * 8
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": _MANIFEST_TYPE,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                   "digest": _store_blob(ecr, repo, config), "size": len(config)},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": _store_blob(ecr, repo, layer), "size": len(layer)}],
    })
    image = ecr.put_image(repositoryName=repo, imageManifest=manifest, imageTag=tag)["image"]
    return image["imageId"]["imageDigest"]


def _listed(ecr, repo: str) -> set:
    pages = ecr.get_paginator("list_images").paginate(repositoryName=repo)
    return {(i.get("imageDigest"), i.get("imageTag")) for p in pages for i in p["imageIds"]}


def _listing_becomes(ecr, repo: str, want: set, budget_s: float) -> set:
    """Poll ListImages until it equals ``want``; raise with the last listing on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _listed(ecr, repo)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"ListImages still reads {sorted(seen)!r}, expected {sorted(want)!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchDeleteImage reports an id pairing one image's tag with another's digest as an
    ImageTagDoesNotMatchDigest failure and deletes neither image for it, while a matching pair in
    the same request is deleted and the refused tag later deletes under its own digest.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_BatchDeleteImage.html
    """
    ecr = ctx.client("ecr")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    poll_s = max(5.0, min(60.0, left / 4))
    repo = ctx.unique_name("sim2real-mismatch-del-").lower()
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))

    first = _push(ecr, repo, "first", "first-tag")
    second = _push(ecr, repo, "second", "second-tag")
    assert first != second, f"the two images share one digest {first!r}, so a pairing proves nothing"
    _listing_becomes(ecr, repo, {(first, "first-tag"), (second, "second-tag")}, poll_s)

    resp = ecr.batch_delete_image(repositoryName=repo, imageIds=[
        {"imageTag": "first-tag", "imageDigest": second},
        {"imageTag": "second-tag", "imageDigest": second},
    ])
    assert resp["failures"] == [{
        "imageId": {"imageDigest": second, "imageTag": "first-tag"},
        "failureCode": "ImageTagDoesNotMatchDigest",
        "failureReason": _MISMATCH_REASON,
    }], f"the mismatched pair was reported as {resp['failures']!r}"
    assert resp["imageIds"] == [{"imageDigest": second, "imageTag": "second-tag"}], (
        f"the matching pair in the same request deleted {resp['imageIds']!r}"
    )

    _listing_becomes(ecr, repo, {(first, "first-tag")}, poll_s)
    kept = ecr.describe_images(repositoryName=repo, imageIds=[{"imageTag": "first-tag"}])
    kept_digests = [d["imageDigest"] for d in kept["imageDetails"]]
    assert kept_digests == [first], (
        f"first-tag resolves to {kept_digests!r} after the refused pairing, expected its own image"
    )

    retry = ecr.batch_delete_image(repositoryName=repo,
                                   imageIds=[{"imageTag": "first-tag", "imageDigest": first}])
    assert retry["failures"] == [], f"the tag under its own digest still failed: {retry['failures']!r}"
    assert retry["imageIds"] == [{"imageDigest": first, "imageTag": "first-tag"}], (
        f"deleting first-tag under its own digest reported {retry['imageIds']!r}"
    )
    _listing_becomes(ecr, repo, set(), poll_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
