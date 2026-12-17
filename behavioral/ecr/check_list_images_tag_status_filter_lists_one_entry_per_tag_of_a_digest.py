"""list-images-tag-status-filter-lists-one-entry-per-tag-of-a-digest."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-images-tag-status-filter-lists-one-entry-per-tag-of-a-digest"
GROUP = "image-listing"
SERVICES = ["ecr"]


def _blob(ecr, repo, payload: bytes) -> dict:
    """Store one blob through the layer-upload API and return its descriptor fields."""
    digest = "sha256:" + hashlib.sha256(payload).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(payload) - 1, layerPartBlob=payload)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return {"digest": digest, "size": len(payload)}


def _image_manifest(ecr, repo, label: str) -> str:
    """A schema 2 manifest whose config and single layer hold check-written bytes for ``label``."""
    layer = _blob(ecr, repo, f"layer for {label}\n".encode())
    config = _blob(ecr, repo, json.dumps(
        {"architecture": "amd64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": []},
         "comment": label}, sort_keys=True).encode())
    return json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json", **config},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", **layer}],
    })


def _entries(ecr, repo, status=None) -> list:
    """Every ListImages entry across pages, optionally filtered by tagStatus."""
    kwargs = {"repositoryName": repo}
    if status is not None:
        kwargs["filter"] = {"tagStatus": status}
    found = []
    for page in ecr.get_paginator("list_images").paginate(**kwargs):
        found.extend(page["imageIds"])
    return found


def _pairs(entries) -> set:
    return {(e.get("imageTag"), e["imageDigest"]) for e in entries}


def _converged(read, want, budget_s: float = 60.0):
    """Re-read until ``read()`` equals ``want``; raise, quoting the last read, if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget_s:.0f} s the listing still answered "
                                 f"{sorted(got, key=str)!r}, expected {sorted(want, key=str)!r}")
        time.sleep(2)


def _drop_repository(ecr, repo) -> None:
    """Force-delete the repository, then read until DescribeRepositories reports it gone."""
    try:
        ecr.delete_repository(repositoryName=repo, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise
    deadline = time.monotonic() + 60
    while True:
        try:
            ecr.describe_repositories(repositoryNames=[repo])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RepositoryNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"repository {repo!r} still describable 60 s after its delete")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListImages gives a digest one imageIds entry per tag, each carrying its imageTag, splits
    TAGGED from UNTAGGED images, and drops a digest once BatchDeleteImage removes its last tag.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ListImages.html
    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_BatchDeleteImage.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-behav-ecr-tagstatus-").lower()
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _drop_repository(ecr, repo))

    shared_manifest = _image_manifest(ecr, repo, "two-tags")
    shared = ecr.put_image(repositoryName=repo, imageManifest=shared_manifest,
                           imageTag="red")["image"]["imageId"]["imageDigest"]
    retag = ecr.put_image(repositoryName=repo, imageManifest=shared_manifest, imageTag="blue")
    assert retag["image"]["imageId"]["imageDigest"] == shared, (
        f"retagging the same manifest produced digest {retag['image']['imageId']!r}, "
        f"expected {shared!r}")
    bare = ecr.put_image(repositoryName=repo, imageManifest=_image_manifest(ecr, repo, "no-tag"))
    bare_digest = bare["image"]["imageId"]["imageDigest"]
    assert bare_digest != shared, "the untagged image must be a distinct digest"

    tagged = _entries(ecr, repo, "TAGGED")
    assert len(tagged) == 2 and all("imageTag" in e for e in tagged), (
        f"ListImages(TAGGED) should hold two entries, each with an imageTag, got {tagged!r}")
    assert _pairs(tagged) == {("red", shared), ("blue", shared)}, (
        f"ListImages(TAGGED) answered {sorted(_pairs(tagged), key=str)!r}")

    untagged = _entries(ecr, repo, "UNTAGGED")
    assert untagged == [{"imageDigest": bare_digest}], (
        f"ListImages(UNTAGGED) should hold only the untagged digest with no imageTag, "
        f"got {untagged!r}")

    everything = _pairs(_entries(ecr, repo, "ANY"))
    assert everything == {("red", shared), ("blue", shared), (None, bare_digest)}, (
        f"ListImages(ANY) answered {sorted(everything, key=str)!r}")

    removed = ecr.batch_delete_image(repositoryName=repo, imageIds=[{"imageTag": "red"}])
    assert removed["failures"] == [], f"removing tag 'red' failed: {removed['failures']!r}"
    after_one = _converged(lambda: _pairs(_entries(ecr, repo, "TAGGED")), {("blue", shared)})
    assert after_one == {("blue", shared)}, (
        f"after removing 'red', ListImages(TAGGED) answered {sorted(after_one, key=str)!r}")
    still_untagged = _pairs(_entries(ecr, repo, "UNTAGGED"))
    assert still_untagged == {(None, bare_digest)}, (
        f"a digest that keeps one tag must not list as UNTAGGED: {sorted(still_untagged, key=str)!r}")

    removed = ecr.batch_delete_image(repositoryName=repo, imageIds=[{"imageTag": "blue"}])
    assert removed["failures"] == [], f"removing tag 'blue' failed: {removed['failures']!r}"
    final = _converged(lambda: _pairs(_entries(ecr, repo, "ANY")), {(None, bare_digest)})
    assert final == {(None, bare_digest)}, (
        f"removing the last tag should delete that image; ListImages(ANY) answered "
        f"{sorted(final, key=str)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
