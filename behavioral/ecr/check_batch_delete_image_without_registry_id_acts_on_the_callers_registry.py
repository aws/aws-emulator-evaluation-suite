"""batch-delete-image-without-registry-id-acts-on-the-callers-registry."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-image-without-registry-id-acts-on-the-callers-registry"
GROUP = "images"
SERVICES = ["ecr"]

_MEDIA = "application/vnd.oci.image.manifest.v1+json"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _blob(ecr, repo: str, data: bytes) -> dict:
    """Upload ``data`` as a blob and return its OCI descriptor fields."""
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(data) - 1, layerPartBlob=data)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return {"digest": digest, "size": len(data)}


def _manifest(ecr, repo: str, text: str) -> str:
    """An OCI image manifest over one check-written layer."""
    layer = _blob(ecr, repo, text.encode())
    config = _blob(ecr, repo, json.dumps(
        {"architecture": "arm64", "os": "linux",
         "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]}}).encode())
    return json.dumps({
        "schemaVersion": 2, "mediaType": _MEDIA,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", **config},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", **layer}],
    })


def _tags_by_digest(ecr, account: str, repo: str) -> dict:
    """Every image in ``repo`` of the named registry, digest -> sorted tags."""
    pages = ecr.get_paginator("describe_images").paginate(registryId=account, repositoryName=repo)
    return {d["imageDigest"]: sorted(d.get("imageTags", []))
            for page in pages for d in page["imageDetails"]}


def _settled(ecr, account: str, repo: str, want: dict) -> dict:
    """Read the registry until it shows ``want``; image reads may trail a write briefly."""
    deadline = time.monotonic() + 60
    while True:
        seen = _tags_by_digest(ecr, account, repo)
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2.0)


def _describe_refusal(ecr, repo: str, digest: str) -> tuple[str, str]:
    """The refusal DescribeImages gives for ``digest`` once the deletion is visible."""
    deadline = time.monotonic() + 60
    while True:
        try:
            found = ecr.describe_images(repositoryName=repo, imageIds=[{"imageDigest": digest}])
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"DescribeImages still finds the deleted image: {found!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """BatchDeleteImage with no registryId acts on the caller's own registry: a tag drops only that
    tag, the last tag or a digest deletes the image, and a missing tag fails beside a success.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_BatchDeleteImage.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-bdi-")
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))

    first = _manifest(ecr, repo, f"first {repo}\n")
    second = _manifest(ecr, repo, f"second {repo}\n")
    d1 = ecr.put_image(repositoryName=repo, imageManifest=first, imageManifestMediaType=_MEDIA,
                       imageTag="one")["image"]["imageId"]["imageDigest"]
    ecr.put_image(repositoryName=repo, imageManifest=first, imageManifestMediaType=_MEDIA,
                  imageTag="one-alias")
    d2 = ecr.put_image(repositoryName=repo, imageManifest=second, imageManifestMediaType=_MEDIA,
                       imageTag="two")["image"]["imageId"]["imageDigest"]
    ecr.put_image(repositoryName=repo, imageManifest=second, imageManifestMediaType=_MEDIA,
                  imageTag="two-alias")
    for digest, text in ((d1, first), (d2, second)):
        want = "sha256:" + hashlib.sha256(text.encode()).hexdigest()
        assert digest == want, f"PutImage reported {digest!r} for a manifest hashing to {want!r}"
    want = {d1: ["one", "one-alias"], d2: ["two", "two-alias"]}
    before = _settled(ecr, ctx.account, repo, want)
    assert before == want, (
        f"the registry named by the caller's account should hold both images, got {before!r}"
    )

    untag = ecr.batch_delete_image(repositoryName=repo, imageIds=[{"imageTag": "one"}])
    assert untag["imageIds"] == [{"imageDigest": d1, "imageTag": "one"}] and not untag["failures"], (
        f"deleting tag 'one' with no registryId answered {untag['imageIds']!r} / "
        f"{untag['failures']!r}"
    )
    want = {d1: ["one-alias"], d2: ["two", "two-alias"]}
    after_untag = _settled(ecr, ctx.account, repo, want)
    assert after_untag == want, (
        f"removing one of two tags must keep the image under its other tag, got {after_untag!r}"
    )

    by_digest = ecr.batch_delete_image(repositoryName=repo, imageIds=[{"imageDigest": d2}])
    deleted = sorted(i.get("imageTag", "") for i in by_digest["imageIds"])
    assert not by_digest["failures"] and {i["imageDigest"] for i in by_digest["imageIds"]} == {d2}, (
        f"deleting {d2!r} by digest with no registryId answered {by_digest!r}"
    )
    assert deleted == ["two", "two-alias"], (
        f"a digest delete reports the image once per tag it removed, got tags {deleted!r}"
    )
    after_digest = _settled(ecr, ctx.account, repo, {d1: ["one-alias"]})
    assert after_digest == {d1: ["one-alias"]}, (
        f"a digest delete must remove the image with all its tags, got {after_digest!r}"
    )

    mixed = ecr.batch_delete_image(
        repositoryName=repo, imageIds=[{"imageTag": "two"}, {"imageTag": "one-alias"}])
    assert mixed["imageIds"] == [{"imageDigest": d1, "imageTag": "one-alias"}], (
        f"the existing tag 'one-alias' should be deleted beside the missing one, got "
        f"{mixed['imageIds']!r}"
    )
    expected_failure = [{"imageId": {"imageTag": "two"}, "failureCode": "ImageNotFound",
                         "failureReason": "Requested image not found"}]
    assert mixed["failures"] == expected_failure, (
        f"the tag already deleted should fail as {expected_failure!r}, got {mixed['failures']!r}"
    )
    remaining = _settled(ecr, ctx.account, repo, {})
    assert remaining == {}, f"deleting the last tag must delete the image, left {remaining!r}"

    got = _describe_refusal(ecr, repo, d1)
    expected = ("ImageNotFoundException",
                f"The image with imageId {{imageDigest:'{d1}', imageTag:'null'}} does not exist "
                f"within the repository with name '{repo}' in the registry with id '{ctx.account}'")
    assert got == expected, f"expected {expected!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
