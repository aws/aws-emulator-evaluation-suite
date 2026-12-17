"""describe-images-with-a-missing-tag-beside-a-present-one-rejected."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-images-with-a-missing-tag-beside-a-present-one-rejected"
GROUP = "image-metadata"
SERVICES = ["ecr"]


def _code_and_message(call) -> tuple:
    """The (code, message) ``call`` is refused with; an accepted call fails, quoting its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _send_blob(ecr, repo, payload: bytes) -> dict:
    digest = "sha256:" + hashlib.sha256(payload).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(payload) - 1, layerPartBlob=payload)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return {"digest": digest, "size": len(payload)}


def _publish(ecr, repo, tag: str) -> str:
    """Push an image of bytes unique to ``tag`` and return its digest."""
    layer = _send_blob(ecr, repo, f"image body for {tag}\n".encode())
    config = _send_blob(ecr, repo, json.dumps(
        {"architecture": "amd64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": []},
         "variant": tag}, sort_keys=True).encode())
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json", **config},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", **layer}],
    })
    return ecr.put_image(repositoryName=repo, imageManifest=manifest,
                         imageTag=tag)["image"]["imageId"]["imageDigest"]


def _tags_listed(ecr, repo) -> set:
    found = set()
    for page in ecr.get_paginator("list_images").paginate(repositoryName=repo,
                                                          filter={"tagStatus": "TAGGED"}):
        found.update(i["imageTag"] for i in page["imageIds"])
    return found


def _delete_repo(ecr, repo) -> None:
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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DescribeImages fails the whole request with ImageNotFoundException, naming the tag, when
    one imageIds entry names a tag the repository lacks, even beside a pushed tag; the identical
    request succeeds once that tag is pushed.
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-behav-ecr-mixed-").lower()
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _delete_repo(ecr, repo))
    present = _publish(ecr, repo, "present")

    # Positive control: the present tag alone describes.
    alone = ecr.describe_images(repositoryName=repo, imageIds=[{"imageTag": "present"}])
    assert [d["imageDigest"] for d in alone["imageDetails"]] == [present], (
        f"DescribeImages by the pushed tag answered {alone['imageDetails']!r}")

    request = [{"imageTag": "present"}, {"imageTag": "pending"}]
    refused = _code_and_message(lambda: ecr.describe_images(repositoryName=repo, imageIds=request))
    expected = ("ImageNotFoundException",
                f"The image with imageId {{imageDigest:'null', imageTag:'pending'}} does not exist "
                f"within the repository with name '{repo}' in the registry with id '{ctx.account}'")
    assert refused == expected, f"DescribeImages with one missing tag answered {refused!r}"
    listed = _tags_listed(ecr, repo)
    assert listed == {"present"}, f"the refused describe changed the repository's tags: {listed!r}"

    pending = _publish(ecr, repo, "pending")
    served = ecr.describe_images(repositoryName=repo, imageIds=request)["imageDetails"]
    got = {(d["imageDigest"], tuple(d.get("imageTags", []))) for d in served}
    assert got == {(present, ("present",)), (pending, ("pending",))}, (
        f"once 'pending' was pushed the identical request answered {served!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
