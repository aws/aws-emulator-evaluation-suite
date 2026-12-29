"""exclusion-filter-change-rescopes-tags-pushed-before-it."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "exclusion-filter-change-rescopes-tags-pushed-before-it"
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
    """Replacing a MUTABLE_WITH_EXCLUSION repository's filters applies to tags already pushed: a tag
    the old filter protected can then be moved, and one the new filter matches no longer can.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-tag-mutability.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-behav-ecr-mwf-").lower()

    ecr.create_repository(
        repositoryName=repo,
        imageTagMutability="MUTABLE_WITH_EXCLUSION",
        imageTagMutabilityExclusionFilters=[{"filterType": "WILDCARD", "filter": "keep-*"}],
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))

    layer = b"layer content for a filter change\n"
    layer_ref = (_upload_blob(ecr, repo, layer), len(layer))
    old = _manifest(ecr, repo, "old", layer_ref)
    new = _manifest(ecr, repo, "new", layer_ref)
    third = _manifest(ecr, repo, "third", layer_ref)

    for tag in ("keep-a", "move-a"):
        ecr.put_image(repositoryName=repo, imageManifest=old,
                      imageManifestMediaType=_MANIFEST_TYPE, imageTag=tag)
    new_digest = "sha256:" + hashlib.sha256(new.encode()).hexdigest()

    code, msg = _error(lambda: ecr.put_image(
        repositoryName=repo, imageManifest=new, imageManifestMediaType=_MANIFEST_TYPE,
        imageTag="keep-a"))
    assert code == "ImageTagAlreadyExistsException", (
        f"moving keep-a under the filter keep-* gave {code!r}: {msg!r}"
    )
    expected = (
        f"The image tag 'keep-a' already exists in the '{repo}' repository and cannot be "
        f"overwritten because the tag is immutable."
    )
    assert msg == expected, f"refusal message was {msg!r}, expected {expected!r}"

    ecr.put_image(repositoryName=repo, imageManifest=new,
                  imageManifestMediaType=_MANIFEST_TYPE, imageTag="move-a")
    assert _digest_of(ecr, repo, "move-a") == new_digest, (
        "move-a, which the filter keep-* does not match, did not move to the new image"
    )

    ecr.put_image_tag_mutability(
        repositoryName=repo,
        imageTagMutability="MUTABLE_WITH_EXCLUSION",
        imageTagMutabilityExclusionFilters=[{"filterType": "WILDCARD", "filter": "move-*"}],
    )
    want = [{"filterType": "WILDCARD", "filter": "move-*"}]
    filters = _settled(
        lambda: ecr.describe_repositories(repositoryNames=[repo])["repositories"][0].get(
            "imageTagMutabilityExclusionFilters"),
        want,
    )
    assert filters == want, f"filters read back as {filters!r}"

    ecr.put_image(repositoryName=repo, imageManifest=new,
                  imageManifestMediaType=_MANIFEST_TYPE, imageTag="keep-a")
    assert _digest_of(ecr, repo, "keep-a") == new_digest, "keep-a did not move to the new image"

    code, msg = _error(lambda: ecr.put_image(
        repositoryName=repo, imageManifest=third, imageManifestMediaType=_MANIFEST_TYPE,
        imageTag="move-a"))
    assert code == "ImageTagAlreadyExistsException", (
        f"moving move-a, which the new filter move-* matches, gave {code!r}: {msg!r}"
    )
    expected = (
        f"The image tag 'move-a' already exists in the '{repo}' repository and cannot be "
        f"overwritten because the tag is immutable."
    )
    assert msg == expected, f"refusal message was {msg!r}, expected {expected!r}"
    held = _digest_of(ecr, repo, "move-a")
    assert held == new_digest, f"move-a names {held!r} after the refused move, expected the new image"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
