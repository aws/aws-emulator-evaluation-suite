"""put-image-manifest-media-type-field-overrides-the-request-parameter."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-image-manifest-media-type-field-overrides-the-request-parameter"
GROUP = "image-push"
SERVICES = ["ecr"]

OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _upload(ecr, repo: str, data: bytes) -> str:
    """Store ``data`` as a blob in ``repo`` through the layer-upload calls."""
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(data) - 1, layerPartBlob=data)
    return ecr.complete_layer_upload(repositoryName=repo, uploadId=upload,
                                     layerDigests=[_sha256(data)])["layerDigest"]


def _listed_tags(ecr, repo: str) -> list:
    pages = ecr.get_paginator("list_images").paginate(repositoryName=repo)
    return sorted(i["imageTag"] for p in pages for i in p["imageIds"] if "imageTag" in i)


def _stored_type(ecr, repo: str, tag: str) -> list:
    """The (imageManifestMediaType, digest) pairs DescribeImages reports for ``tag``."""
    try:
        details = ecr.describe_images(repositoryName=repo, imageIds=[{"imageTag": tag}])["imageDetails"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ImageNotFoundException":
            raise
        details = []  # a just-pushed tag that is not visible yet; the caller polls
    return [(d["imageManifestMediaType"], d["imageDigest"]) for d in details]


def _settles(read, want, budget_s: float):
    """Poll ``read()`` until it returns ``want``; raise with the last answer on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"read settled on {got!r}, expected {want!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A manifest's own mediaType decides the stored type over PutImage's imageManifestMediaType;
    the parameter types a manifest that carries none, and a manifest with neither is refused.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_PutImage.html
    """
    ecr = ctx.client("ecr")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    poll_s = max(5.0, min(60.0, left / 4))
    repo = ctx.unique_name("sim2real-mediatype-").lower()
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))

    config = json.dumps({"architecture": "arm64", "os": "linux",
                         "rootfs": {"type": "layers", "diff_ids": []}}).encode()
    layer = b"media type precedence layer\n" * 4
    body = {
        "schemaVersion": 2,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                   "digest": _upload(ecr, repo, config), "size": len(config)},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": _upload(ecr, repo, layer), "size": len(layer)}],
    }
    typed = json.dumps({**body, "mediaType": OCI_MANIFEST})
    untyped = json.dumps(body)

    put = ecr.put_image(repositoryName=repo, imageManifest=typed, imageTag="declared",
                        imageManifestMediaType=DOCKER_MANIFEST)["image"]
    assert put["imageManifestMediaType"] == OCI_MANIFEST, (
        f"a manifest declaring {OCI_MANIFEST!r} under a {DOCKER_MANIFEST!r} parameter was stored "
        f"as {put['imageManifestMediaType']!r}"
    )
    assert put["imageId"]["imageDigest"] == _sha256(typed.encode()), (
        f"the declared manifest got digest {put['imageId']['imageDigest']!r}, not the sha256 of its bytes"
    )
    _settles(lambda: _stored_type(ecr, repo, "declared"), [(OCI_MANIFEST, _sha256(typed.encode()))],
             poll_s)
    fetched = ecr.batch_get_image(repositoryName=repo, imageIds=[{"imageTag": "declared"}],
                                  acceptedMediaTypes=[OCI_MANIFEST])
    assert fetched["failures"] == [], f"BatchGetImage failed: {fetched['failures']!r}"
    assert fetched["images"][0]["imageManifest"] == typed, (
        "BatchGetImage did not return the declared manifest byte for byte"
    )

    refused = _refusal(lambda: ecr.put_image(repositoryName=repo, imageManifest=untyped,
                                             imageTag="untyped"))
    assert refused == (
        "InvalidParameterException",
        "Invalid parameter at 'ImageManifest' failed to satisfy constraint: 'Invalid JSON syntax'",
    ), f"a manifest with no mediaType and no parameter answered {refused!r}"
    _settles(lambda: _listed_tags(ecr, repo), ["declared"], poll_s)

    put = ecr.put_image(repositoryName=repo, imageManifest=untyped, imageTag="untyped",
                        imageManifestMediaType=OCI_MANIFEST)["image"]
    assert put["imageManifestMediaType"] == OCI_MANIFEST, (
        f"the parameter typed the bare manifest as {put['imageManifestMediaType']!r}"
    )
    assert _sha256(untyped.encode()) != _sha256(typed.encode()), "the two manifests share a digest"
    _settles(lambda: _stored_type(ecr, repo, "untyped"), [(OCI_MANIFEST, _sha256(untyped.encode()))],
             poll_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
