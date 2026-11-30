"""ecsdeploy-empty-repository-describe-image-by-tag-rejected."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsdeploy-empty-repository-describe-image-by-tag-rejected"
GROUP = "negative-boundary"
SERVICES = ["ecr"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An empty repository lists nothing and an unfiltered describe is [], but a tag-filtered
    describe raises ImageNotFoundException until the tag is pushed through the registry API —
    after which the same call resolves to the pushed manifest's digest and ListImages counts it.
    """
    ecr = ctx.client("ecr")
    name = _repo(ctx, ecr)["repositoryName"]
    listed = ecr.list_images(repositoryName=name)["imageIds"]
    assert listed == [], f"a new repository lists no image; got {listed!r}"
    details = ecr.describe_images(repositoryName=name)["imageDetails"]
    assert details == [], f"an unfiltered describe of an empty repository is []; got {details!r}"
    code, message = _error(lambda: ecr.describe_images(
        repositoryName=name, imageIds=[{"imageTag": "latest"}]))
    expected_message = (
        f"The image with imageId {{imageDigest:'null', imageTag:'latest'}} does not exist "
        f"within the repository with name '{name}' in the registry with id '{ctx.account}'")
    assert (code, message) == ("ImageNotFoundException", expected_message), (
        f"describing an absent tag must be refused with the exact imageId echoed back; "
        f"got {code!r}: {message!r}, expected ImageNotFoundException {expected_message!r}")

    digest = _push_image(ecr, name, "latest")
    found = ecr.describe_images(repositoryName=name, imageIds=[{"imageTag": "latest"}])["imageDetails"]
    assert [(d["imageDigest"], d["imageTags"]) for d in found] == [(digest, ["latest"])], (
        f"the pushed tag resolves to digest {digest!r}; got {found!r}")
    listed = ecr.list_images(repositoryName=name)["imageIds"]
    assert listed == [{"imageDigest": digest, "imageTag": "latest"}], f"ListImages now {listed!r}"


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; ``not_found`` codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _repo(ctx, ecr) -> dict:
    """An ECR repository configured with no scan on push and AES256 encryption."""
    name = ctx.unique_name("sim2real-ecsdeploy-repo-")
    repo = ecr.create_repository(
        repositoryName=name, imageScanningConfiguration={"scanOnPush": False},
        encryptionConfiguration={"encryptionType": "AES256"},
        tags=[{"Key": "sim2real", "Value": "ecsdeploy"}])["repository"]
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=name, force=True),
        "RepositoryNotFoundException"))
    return repo


def _push_image(ecr, repo: str, tag: str) -> str:
    """Push a one-layer image through the registry API (no docker); return the manifest digest."""
    raw_buf = io.BytesIO()
    with tarfile.open(fileobj=raw_buf, mode="w") as tf:
        data = b"sim2real ecsdeploy\n"
        info = tarfile.TarInfo("sim2real.txt")
        info.size, info.mtime = len(data), 0
        tf.addfile(info, io.BytesIO(data))
    raw = raw_buf.getvalue()
    layer = gzip.compress(raw, mtime=0)
    layer_digest = _upload_blob(ecr, repo, layer)
    config = json.dumps({"architecture": "amd64", "os": "linux", "rootfs": {
        "type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(raw).hexdigest()]}},
        separators=(",", ":")).encode()
    config_digest = _upload_blob(ecr, repo, config)
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": len(config), "digest": config_digest},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": len(layer), "digest": layer_digest}]}, separators=(",", ":"))
    ecr.put_image(repositoryName=repo, imageManifest=manifest, imageTag=tag)
    return "sha256:" + hashlib.sha256(manifest.encode()).hexdigest()


def _upload_blob(ecr, repo: str, blob: bytes) -> str:
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(blob) - 1, layerPartBlob=blob)
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return digest


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
