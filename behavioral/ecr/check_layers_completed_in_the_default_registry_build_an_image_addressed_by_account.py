"""layers-completed-in-the-default-registry-build-an-image-addressed-by-account."""
from __future__ import annotations

import hashlib
import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layers-completed-in-the-default-registry-build-an-image-addressed-by-account"
GROUP = "image-data-plane"
SERVICES = ["ecr"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _digest(blob: bytes) -> str:
    return "sha256:" + hashlib.sha256(blob).hexdigest()


def _push_blob(ecr, repo: str, blob: bytes) -> dict:
    """Upload ``blob`` in one part with no registryId anywhere; return the completion answer."""
    upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    assert re.fullmatch(r"[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", upload_id), (
        f"InitiateLayerUpload returned an uploadId of unexpected form {upload_id!r}"
    )
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload_id, partFirstByte=0,
                          partLastByte=len(blob) - 1, layerPartBlob=blob)
    done = ecr.complete_layer_upload(repositoryName=repo, uploadId=upload_id,
                                     layerDigests=[_digest(blob)])
    assert done["uploadId"] == upload_id, (
        f"CompleteLayerUpload answered uploadId {done.get('uploadId')!r}, not the one it completed"
    )
    return done


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Layers completed with no registryId land in the caller's own registry: the answer names the
    account, and the account-addressed availability check, PutImage and BatchGetImage all use them.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_CompleteLayerUpload.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-defreg-").lower()
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))

    layer = f"layer bytes for {repo}\n".encode() * 64
    config = json.dumps({"architecture": "amd64", "os": "linux",
                         "rootfs": {"type": "layers", "diff_ids": [_digest(layer)]}},
                        sort_keys=True).encode()

    for blob in (config, layer):
        done = _push_blob(ecr, repo, blob)
        assert (done["registryId"], done["repositoryName"], done["layerDigest"]) == (
            ctx.account, repo, _digest(blob)
        ), (
            f"CompleteLayerUpload answered repositoryName {done.get('repositoryName')!r}, "
            f"layerDigest {done.get('layerDigest')!r}, a registryId "
            f"{'equal to' if done.get('registryId') == ctx.account else 'other than'} the caller's"
        )

    check = ecr.batch_check_layer_availability(
        registryId=ctx.account, repositoryName=repo, layerDigests=[_digest(config), _digest(layer)]
    )
    assert check["failures"] == [], f"account-addressed availability check failed: {check['failures']!r}"
    seen = {x["layerDigest"]: (x["layerAvailability"], x["layerSize"]) for x in check["layers"]}
    assert seen == {_digest(config): ("AVAILABLE", len(config)),
                    _digest(layer): ("AVAILABLE", len(layer))}, (
        f"layers under the account's registry were {seen!r}"
    )

    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": len(config), "digest": _digest(config)},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": len(layer), "digest": _digest(layer)}],
    }, indent=3)
    put = ecr.put_image(registryId=ctx.account, repositoryName=repo, imageManifest=manifest,
                        imageTag="v1")["image"]
    assert put["imageId"]["imageDigest"] == _digest(manifest.encode()), (
        f"PutImage digest {put['imageId'].get('imageDigest')!r} is not the manifest's sha256"
    )

    got = ecr.batch_get_image(registryId=ctx.account, repositoryName=repo,
                              imageIds=[{"imageTag": "v1"}])
    assert got["failures"] == [], f"BatchGetImage by account failed: {got['failures']!r}"
    assert [i["imageManifest"] for i in got["images"]] == [manifest], (
        f"BatchGetImage returned {len(got['images'])} image(s) whose manifest differs from the one put"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
