"""describe-images-on-a-namespace-parent-of-a-repository-rejected."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-images-on-a-namespace-parent-of-a-repository-rejected"
GROUP = "image-metadata"
SERVICES = ["ecr"]


def _refusal(call) -> tuple:
    """(code, message) of the error ``call`` raises; a success fails the check, quoting it."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _store(ecr, repo, payload: bytes) -> dict:
    digest = "sha256:" + hashlib.sha256(payload).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(payload) - 1, layerPartBlob=payload)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return {"digest": digest, "size": len(payload)}


def _push(ecr, repo, tag: str) -> str:
    """Push a one-layer image of check-written bytes under ``tag``; return its digest."""
    layer = _store(ecr, repo, b"namespaced repository layer\n")
    config = _store(ecr, repo, json.dumps(
        {"architecture": "arm64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": []}}
    ).encode())
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json", **config},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", **layer}],
    })
    put = ecr.put_image(repositoryName=repo, imageManifest=manifest, imageTag=tag)
    return put["image"]["imageId"]["imageDigest"]


def _remove(ecr, repo) -> None:
    """Force-delete ``repo`` and wait until it no longer describes."""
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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A namespace prefix is not a repository: DescribeImages on the parent of an existing
    repository is refused RepositoryNotFoundException while the namespaced repository lists its
    image, and the namespaced repository answers the same refusal once deleted.
    """
    ecr = ctx.client("ecr")
    parent = ctx.unique_name("sim2real-behav-ecr-ns-").lower()
    child = f"{parent}/leaf"
    ecr.create_repository(repositoryName=child, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _remove(ecr, child))
    digest = _push(ecr, child, "current")

    # Positive control: the namespaced repository itself describes its image.
    listed = ecr.describe_images(repositoryName=child)["imageDetails"]
    assert [(d["imageDigest"], d.get("imageTags")) for d in listed] == [(digest, ["current"])], (
        f"DescribeImages on the namespaced repository answered {listed!r}")

    missing = f"The repository with name '{parent}' does not exist in the registry with id '{ctx.account}'"
    refused = _refusal(lambda: ecr.describe_images(repositoryName=parent))
    assert refused == ("RepositoryNotFoundException", missing), (
        f"DescribeImages on the namespace parent answered {refused!r}")

    # The refusal created nothing: the parent still is no repository, the child is untouched.
    parent_read = _refusal(lambda: ecr.describe_repositories(repositoryNames=[parent]))
    assert parent_read == ("RepositoryNotFoundException", missing), (
        f"DescribeRepositories on the namespace parent answered {parent_read!r}")
    again = ecr.describe_images(repositoryName=child)["imageDetails"]
    assert [d["imageDigest"] for d in again] == [digest], (
        f"the namespaced repository's images changed after the refusal: {again!r}")

    _remove(ecr, child)
    gone = _refusal(lambda: ecr.describe_images(repositoryName=child))
    assert gone == ("RepositoryNotFoundException",
                    f"The repository with name '{child}' does not exist in the registry with id "
                    f"'{ctx.account}'"), f"DescribeImages on the deleted repository answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
