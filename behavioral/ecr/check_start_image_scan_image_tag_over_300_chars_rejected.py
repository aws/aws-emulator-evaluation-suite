"""start-image-scan-image-tag-over-300-chars-rejected."""
from __future__ import annotations

import hashlib
import io
import json
import tarfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-image-scan-image-tag-over-300-chars-rejected"
GROUP = "image-scanning"
SERVICES = ["ecr"]

_TAG_LIMIT = 300
_TAG_RULE = "^[a-zA-Z0-9-_.]{1,300}$"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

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


def _upload(ecr, repo: str, payload: bytes) -> dict:
    digest = "sha256:" + hashlib.sha256(payload).hexdigest()
    upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload_id, partFirstByte=0,
        partLastByte=len(payload) - 1, layerPartBlob=payload,
    )
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload_id, layerDigests=[digest])
    return {"digest": digest, "size": len(payload)}


def _push(ecr, repo: str, tag: str) -> str:
    """Push a one-file OCI image under ``tag`` and return its manifest digest."""
    text = f"tag length probe for {repo}\n".encode()
    tar_out = io.BytesIO()
    with tarfile.open(fileobj=tar_out, mode="w") as tar:
        item = tarfile.TarInfo(name="etc/motd")
        item.size = len(text)
        tar.addfile(item, io.BytesIO(text))
    layer_bytes = tar_out.getvalue()
    layer = _upload(ecr, repo, layer_bytes)
    config = _upload(ecr, repo, json.dumps({
        "architecture": "amd64",
        "os": "linux",
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(layer_bytes).hexdigest()]},
    }).encode())
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", **config},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", **layer}],
    })
    put = ecr.put_image(
        repositoryName=repo, imageManifest=manifest, imageTag=tag,
        imageManifestMediaType="application/vnd.oci.image.manifest.v1+json",
    )
    digest = put["image"]["imageId"]["imageDigest"]
    assert digest == "sha256:" + hashlib.sha256(manifest.encode()).hexdigest(), (
        f"the image digest {digest!r} is not the sha256 of the manifest that was pushed"
    )
    return digest


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartImageScan refuses a 301-character imageTag with InvalidParameterException and starts
    no scan, while the same image addressed by its 300-character tag, the limit, is scanned.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ImageIdentifier.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-scantag-").lower()
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=repo, force=True), "RepositoryNotFoundException"
    ))

    at_limit = ("build." + "7" * _TAG_LIMIT)[:_TAG_LIMIT]
    assert len(at_limit) == _TAG_LIMIT, f"the limit tag has {len(at_limit)} characters"
    digest = _push(ecr, repo, at_limit)

    over = at_limit + "x"
    got = _refusal(lambda: ecr.start_image_scan(repositoryName=repo, imageId={"imageTag": over}))
    assert got == (
        "InvalidParameterException",
        f"Invalid parameter at 'imageTag' failed to satisfy constraint: 'must satisfy regular expression '{_TAG_RULE}''",
    ), f"a {len(over)}-character imageTag answered {got!r}"

    absent = _refusal(lambda: ecr.describe_image_scan_findings(repositoryName=repo, imageId={"imageDigest": digest}))
    assert absent == (
        "ScanNotFoundException",
        f"Image scan does not exist for the image with '{{imageDigest:'{digest}', imageTag:'null'}}' "
        f"in the repository with name '{repo}' in the registry with id '{ctx.account}'",
    ), f"reading the image's scan after the refusal answered {absent!r}"

    # Legal neighbour: the tag at exactly the limit names the image and starts its scan.
    started = ecr.start_image_scan(repositoryName=repo, imageId={"imageTag": at_limit})
    assert started["imageId"] == {"imageTag": at_limit, "imageDigest": digest}, (
        f"the scan by the {_TAG_LIMIT}-character tag started for {started['imageId']!r}"
    )
    found = ecr.describe_image_scan_findings(repositoryName=repo, imageId={"imageTag": at_limit})
    assert found["imageId"]["imageDigest"] == digest, (
        f"scan findings by the {_TAG_LIMIT}-character tag name {found['imageId']!r}, not the pushed image"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
