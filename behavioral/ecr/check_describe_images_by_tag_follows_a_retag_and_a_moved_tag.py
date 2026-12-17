"""describe-images-by-tag-follows-a-retag-and-a-moved-tag."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-images-by-tag-follows-a-retag-and-a-moved-tag"
GROUP = "image-metadata"
SERVICES = ["ecr"]


def _upload(ecr, repo, payload: bytes) -> dict:
    digest = "sha256:" + hashlib.sha256(payload).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(payload) - 1, layerPartBlob=payload)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return {"digest": digest, "size": len(payload)}


def _manifest_for(ecr, repo, build: str) -> str:
    """A schema 2 manifest for an image whose config and layer name ``build``."""
    layer = _upload(ecr, repo, f"build {build} payload\n".encode())
    config = _upload(ecr, repo, json.dumps(
        {"architecture": "amd64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": []},
         "author": build}, sort_keys=True).encode())
    return json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json", **config},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", **layer}],
    })


def _by_tag(ecr, repo, tag: str) -> list:
    """(digest, sorted tags) for each detail DescribeImages returns for ``tag``."""
    details = ecr.describe_images(repositoryName=repo, imageIds=[{"imageTag": tag}])["imageDetails"]
    return [(d["imageDigest"], sorted(d.get("imageTags", []))) for d in details]


def _settled(read, want, budget_s: float):
    """Re-read until ``read()`` equals ``want``; raise, quoting the last read, if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget_s:.0f} s the read still answered {got!r}, "
                                 f"expected {want!r}")
        time.sleep(2)


def _cleanup_repo(ecr, repo) -> None:
    """Force-delete ``repo`` and read until it is gone."""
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
    """PutImage of an existing manifest under a new tag adds the tag to the same digest, so
    DescribeImages by either tag returns one detail with both; pushing other content under the
    new tag moves it to the new digest and leaves the first image with its original tag only.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-retag.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-behav-ecr-retag-").lower()
    ecr.create_repository(repositoryName=repo, imageTagMutability="MUTABLE",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _cleanup_repo(ecr, repo))

    first_manifest = _manifest_for(ecr, repo, "first")
    first = ecr.put_image(repositoryName=repo, imageManifest=first_manifest,
                          imageTag="v1")["image"]["imageId"]["imageDigest"]

    # Retag the way the guide does: fetch the manifest, put it back under a new tag.
    fetched = ecr.batch_get_image(repositoryName=repo, imageIds=[{"imageTag": "v1"}])
    assert fetched["failures"] == [] and len(fetched["images"]) == 1, (
        f"BatchGetImage by 'v1' answered {fetched!r}")
    retag = ecr.put_image(repositoryName=repo, imageManifest=fetched["images"][0]["imageManifest"],
                          imageTag="stable")["image"]["imageId"]
    assert retag == {"imageDigest": first, "imageTag": "stable"}, (
        f"retagging answered imageId {retag!r}, expected the original digest under 'stable'")

    both = [(first, ["stable", "v1"])]
    via_stable = _settled(lambda: _by_tag(ecr, repo, "stable"), both, 60.0)
    assert via_stable == both, (
        f"DescribeImages by 'stable' answered {via_stable!r}, expected {both!r}")
    via_v1 = _settled(lambda: _by_tag(ecr, repo, "v1"), both, 60.0)
    assert via_v1 == both, f"DescribeImages by 'v1' answered {via_v1!r}, expected {both!r}"

    second = ecr.put_image(repositoryName=repo, imageManifest=_manifest_for(ecr, repo, "second"),
                           imageTag="stable")["image"]["imageId"]["imageDigest"]
    assert second != first, "the second build must be a distinct digest"
    moved = _settled(lambda: _by_tag(ecr, repo, "stable"), [(second, ["stable"])], 60.0)
    assert moved == [(second, ["stable"])], (
        f"after pushing new content as 'stable', DescribeImages by it answered {moved!r}")
    original = _settled(lambda: _by_tag(ecr, repo, "v1"), [(first, ["v1"])], 60.0)
    assert original == [(first, ["v1"])], (
        f"the first image should keep only 'v1' once 'stable' moved, got {original!r}")
    pulled = ecr.batch_get_image(repositoryName=repo, imageIds=[{"imageTag": "v1"}])["images"]
    assert [i["imageManifest"] for i in pulled] == [first_manifest], (
        "the first image's manifest changed after its second tag moved away")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
