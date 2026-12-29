"""batch-delete-image-malformed-digest-rejected-beside-a-deleted-tag."""
from __future__ import annotations

import hashlib
import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-image-malformed-digest-rejected-beside-a-deleted-tag"
GROUP = "image-deletion"
SERVICES = ["ecr"]

_TYPE = "application/vnd.oci.image.manifest.v1+json"
_BAD_DIGEST = "sha256:zz-not-a-hex-digest"
_BAD_REASON = (
    "Invalid request parameters: image digest should satisfy the regex "
    "'[a-zA-Z0-9-_+.]{1,20}:[a-fA-F0-9]{1,128}'"
)


def _hash(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _remove_unless_gone(undo, *not_found: str):
    """Teardown that raises unless the failure is one of the resource's not-found codes."""

    def perform() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return perform


def _blob(ecr, repo: str, data: bytes) -> None:
    """Upload ``data`` in one part and confirm it committed under its own sha256."""
    uid = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=uid, partFirstByte=0,
                          partLastByte=len(data) - 1, layerPartBlob=data)
    out = ecr.complete_layer_upload(repositoryName=repo, uploadId=uid, layerDigests=[_hash(data)])
    assert out["layerDigest"] == _hash(data), f"blob committed as {out['layerDigest']!r}"


def _listed(ecr, repo: str) -> list:
    """Sorted (digest, tag) pairs ListImages reports for ``repo``."""
    pairs = []
    for page in ecr.get_paginator("list_images").paginate(repositoryName=repo):
        pairs.extend((i["imageDigest"], i.get("imageTag")) for i in page["imageIds"])
    return sorted(pairs, key=lambda p: (p[0], p[1] or ""))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchDeleteImage reports a digest that is not algorithm:hex as InvalidImageDigest and deletes
    nothing for it, while the tag named beside it in the same request is deleted.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ImageFailure.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-ecr-bdbad-").lower()
    resp = ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_remove_unless_gone(lambda r=repo: ecr.delete_repository(repositoryName=r, force=True),
                                       "RepositoryNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:ecr:{re.escape(ctx.region)}:{ctx.account}:repository/{re.escape(repo)}",
        resp["repository"]["repositoryArn"],
    ), f"repository ARN has an unexpected form: {resp['repository']['repositoryArn']!r}"

    layer = b"content of a layer kept through a malformed-digest delete\n" * 3
    _blob(ecr, repo, layer)
    digests = {}
    for tag in ("keep", "toss"):
        config = json.dumps({"architecture": "amd64", "os": "linux", "config": {"Labels": {"t": tag}},
                             "rootfs": {"type": "layers", "diff_ids": []}}).encode()
        _blob(ecr, repo, config)
        body = json.dumps({
            "schemaVersion": 2, "mediaType": _TYPE,
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                       "size": len(config), "digest": _hash(config)},
            "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar",
                        "size": len(layer), "digest": _hash(layer)}],
        })
        got = ecr.put_image(repositoryName=repo, imageManifest=body, imageManifestMediaType=_TYPE,
                            imageTag=tag)["image"]["imageId"]
        assert got == {"imageDigest": _hash(body.encode()), "imageTag": tag}, f"PutImage stored {got!r}"
        digests[tag] = got["imageDigest"]
    start = _listed(ecr, repo)
    expected_start = sorted([(digests["keep"], "keep"), (digests["toss"], "toss")])
    assert start == expected_start, f"before the delete ListImages reported {start!r}"

    answer = ecr.batch_delete_image(repositoryName=repo,
                                    imageIds=[{"imageDigest": _BAD_DIGEST}, {"imageTag": "toss"}])
    assert answer["imageIds"] == [{"imageDigest": digests["toss"], "imageTag": "toss"}], (
        f"the request deleted {answer['imageIds']!r}, expected only the tagged image"
    )
    assert [(f["imageId"], f["failureCode"], f["failureReason"]) for f in answer["failures"]] == [
        ({"imageDigest": _BAD_DIGEST}, "InvalidImageDigest", _BAD_REASON)
    ], f"the malformed digest failed as {answer['failures']!r}"

    end = _listed(ecr, repo)
    assert end == [(digests["keep"], "keep")], f"after the delete ListImages reports {end!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
