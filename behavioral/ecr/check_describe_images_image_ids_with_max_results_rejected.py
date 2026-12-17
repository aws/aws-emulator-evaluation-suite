"""describe-images-image-ids-with-max-results-rejected."""
from __future__ import annotations

import hashlib
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-images-image-ids-with-max-results-rejected"
GROUP = "image-query"
SERVICES = ["ecr"]

_MEDIA = "application/vnd.oci.image.manifest.v1+json"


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
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _blob(ecr, repo: str, data: bytes) -> str:
    """Upload ``data`` as one layer part and return its digest."""
    upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload_id, partFirstByte=0,
                          partLastByte=len(data) - 1, layerPartBlob=data)
    digest = _digest(data)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload_id, layerDigests=[digest])
    return digest


def _push_oci(ecr, repo: str, tag: str, note: str) -> tuple[str, int]:
    """Push an OCI image with one opaque layer; returns (manifest digest, layer+config bytes)."""
    layer = f"describe-images sample payload: {note}\n".encode() * 8
    config = json.dumps({"architecture": "arm64", "os": "linux",
                         "rootfs": {"type": "layers", "diff_ids": [_digest(layer)]}}).encode()
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": _MEDIA,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                   "digest": _blob(ecr, repo, config), "size": len(config)},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": _blob(ecr, repo, layer), "size": len(layer)}],
    }, separators=(",", ":"))
    ecr.put_image(repositoryName=repo, imageManifest=manifest, imageManifestMediaType=_MEDIA,
                  imageTag=tag)
    return _digest(manifest.encode()), len(layer)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """DescribeImages pages with maxResults or looks up imageIds, never both: the pair is
    refused, while each alone describes the pushed image by the digest of its manifest bytes.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_DescribeImages.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-dimgmax-")
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))
    digest, layer_size = _push_oci(ecr, repo, "build-7", ctx.unique_name("note-"))

    looked_up = ecr.describe_images(repositoryName=repo, imageIds=[{"imageTag": "build-7"}])
    details = looked_up["imageDetails"]
    assert [d["imageDigest"] for d in details] == [digest], (
        f"lookup by tag described digests {[d['imageDigest'] for d in details]!r}, expected one "
        f"image with the manifest's own digest"
    )
    assert details[0]["imageTags"] == ["build-7"], f"image tags were {details[0]['imageTags']!r}"
    assert details[0]["imageManifestMediaType"] == _MEDIA, (
        f"media type was {details[0]['imageManifestMediaType']!r}, expected {_MEDIA!r}"
    )
    assert details[0]["imageSizeInBytes"] >= layer_size, (
        f"imageSizeInBytes {details[0]['imageSizeInBytes']!r} is below the layer's {layer_size}"
    )

    paged = ecr.describe_images(repositoryName=repo, maxResults=1)
    assert [d["imageDigest"] for d in paged["imageDetails"]] == [digest], (
        f"a one-item page described {[d['imageDigest'] for d in paged['imageDetails']]!r}"
    )
    assert "nextToken" not in paged, "a page holding the only image still returned a nextToken"

    refused = _refusal(lambda: ecr.describe_images(
        repositoryName=repo, imageIds=[{"imageTag": "build-7"}], maxResults=1))
    assert refused == (
        "InvalidParameterException",
        "Invalid parameter at 'MaxResults' failed to satisfy constraint: "
        "'Cannot provide MaxResults if providing ImageIds'",
    ), f"imageIds together with maxResults was answered {refused!r}"

    again = ecr.describe_images(repositoryName=repo, imageIds=[{"imageDigest": digest}])
    assert [(d["imageDigest"], d["imageTags"]) for d in again["imageDetails"]] == [
        (digest, ["build-7"])
    ], f"lookup by digest after the refusal described {again['imageDetails']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
