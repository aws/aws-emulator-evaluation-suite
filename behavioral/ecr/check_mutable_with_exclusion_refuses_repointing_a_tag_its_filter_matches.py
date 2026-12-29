"""mutable-with-exclusion-refuses-repointing-a-tag-its-filter-matches."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mutable-with-exclusion-refuses-repointing-a-tag-its-filter-matches"
GROUP = "tag-mutability"
SERVICES = ["ecr"]

_MANIFEST_TYPE = "application/vnd.docker.distribution.manifest.v2+json"
_CONFIG_TYPE = "application/vnd.docker.container.image.v1+json"
_LAYER_TYPE = "application/vnd.docker.image.rootfs.diff.tar.gzip"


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


def _error(fn) -> tuple[str, str]:
    """The code and message ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _upload_blob(ecr, repo: str, blob: bytes) -> str:
    """Upload ``blob`` as one layer part and return its sha256 digest."""
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()
    upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload_id, partFirstByte=0,
        partLastByte=len(blob) - 1, layerPartBlob=blob,
    )
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload_id, layerDigests=[digest])
    return digest


def _manifest(ecr, repo: str, label: str, layer: tuple[str, int]) -> str:
    """A schema 2 manifest whose config blob carries ``label``, so each label is its own digest."""
    config = json.dumps(
        {"architecture": "amd64", "os": "linux", "config": {"Labels": {"build": label}},
         "rootfs": {"type": "layers", "diff_ids": [layer[0]]}},
        sort_keys=True,
    ).encode()
    config_digest = _upload_blob(ecr, repo, config)
    return json.dumps({
        "schemaVersion": 2,
        "mediaType": _MANIFEST_TYPE,
        "config": {"mediaType": _CONFIG_TYPE, "size": len(config), "digest": config_digest},
        "layers": [{"mediaType": _LAYER_TYPE, "size": layer[1], "digest": layer[0]}],
    })


def _digest_of(ecr, repo: str, tag: str) -> str:
    images = ecr.batch_get_image(repositoryName=repo, imageIds=[{"imageTag": tag}])["images"]
    assert len(images) == 1, f"tag {tag!r} resolved to {len(images)} image(s): {images!r}"
    return images[0]["imageId"]["imageDigest"]


def _settled(read, want, budget_s: float = 60.0):
    """Re-read until ``read()`` equals ``want`` or the budget ends; return the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """In a MUTABLE_WITH_EXCLUSION repository a tag the WILDCARD filter matches cannot be moved to
    another image and keeps its digest, while tags outside the filter, including the filter's
    literal stem without its wildcard suffix, move freely.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-tag-mutability.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-behav-ecr-mwe-").lower()

    ecr.create_repository(
        repositoryName=repo,
        imageTagMutability="MUTABLE_WITH_EXCLUSION",
        imageTagMutabilityExclusionFilters=[{"filterType": "WILDCARD", "filter": "frozen-*"}],
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))

    layer = b"layer bytes written by the check\n"
    layer_ref = (_upload_blob(ecr, repo, layer), len(layer))
    first = _manifest(ecr, repo, "first", layer_ref)
    second = _manifest(ecr, repo, "second", layer_ref)

    first_digest = None
    for tag in ("frozen-1", "frozen", "edge"):
        pushed = ecr.put_image(repositoryName=repo, imageManifest=first,
                               imageManifestMediaType=_MANIFEST_TYPE, imageTag=tag)
        first_digest = pushed["image"]["imageId"]["imageDigest"]
    second_digest = "sha256:" + hashlib.sha256(second.encode()).hexdigest()
    assert first_digest != second_digest, "the two manifests share a digest"

    code, msg = _error(lambda: ecr.put_image(
        repositoryName=repo, imageManifest=second, imageManifestMediaType=_MANIFEST_TYPE,
        imageTag="frozen-1"))
    assert code == "ImageTagAlreadyExistsException", (
        f"repointing frozen-1, which the filter frozen-* matches, gave {code!r}: {msg!r}"
    )
    expected = (
        f"The image tag 'frozen-1' already exists in the '{repo}' repository and cannot be "
        f"overwritten because the tag is immutable."
    )
    assert msg == expected, f"refusal message was {msg!r}, expected {expected!r}"

    held = _digest_of(ecr, repo, "frozen-1")
    assert held == first_digest, f"frozen-1 now names {held!r}, expected the first image"

    for tag in ("frozen", "edge"):
        moved = ecr.put_image(repositoryName=repo, imageManifest=second,
                              imageManifestMediaType=_MANIFEST_TYPE, imageTag=tag)
        got = moved["image"]["imageId"]["imageDigest"]
        assert got == second_digest, f"pushing the second image as {tag!r} returned {got!r}"
        now = _digest_of(ecr, repo, tag)
        assert now == second_digest, f"tag {tag!r} names {now!r} after the move, expected second"

    def listing():
        pages = ecr.get_paginator("describe_images").paginate(repositoryName=repo)
        return {d["imageDigest"]: sorted(d.get("imageTags", []))
                for page in pages for d in page["imageDetails"]}

    want = {first_digest: ["frozen-1"], second_digest: ["edge", "frozen"]}
    by_digest = _settled(listing, want)
    assert by_digest == want, (
        f"images and their tags were {by_digest!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
