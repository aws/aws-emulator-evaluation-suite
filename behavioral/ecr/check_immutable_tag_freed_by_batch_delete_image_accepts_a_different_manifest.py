"""immutable-tag-freed-by-batch-delete-image-accepts-a-different-manifest."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "immutable-tag-freed-by-batch-delete-image-accepts-a-different-manifest"
GROUP = "image-retag"
SERVICES = ["ecr"]

_TAGS = [{"Key": "sim2real", "Value": "ecsnrt"}, {"Key": "sim2real:managed", "Value": "true"}]
TAG = "dev_build_service_main"


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """IMMUTABLE forbids overwriting a tag, not deleting it: after BatchDeleteImage frees the tag a
    different manifest can take it, and the new binding is immutable in turn.
    """
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-ecsnrt-repo-")
    repo = ecr.create_repository(repositoryName=name, imageTagMutability="IMMUTABLE",
                                 tags=list(_TAGS))["repository"]
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=name, force=True),
                             "RepositoryNotFoundException"))
    assert repo["imageTagMutability"] == "IMMUTABLE", f"the repository reads {repo['imageTagMutability']!r}"
    first, second = _image_blobs("/first"), _image_blobs("/second")
    assert first["digest"] != second["digest"], "the two manifests must differ"
    d1 = _push(ecr, name, first, TAG)
    taken = (f"The image tag '{TAG}' already exists in the '{name}' repository and cannot be "
             f"overwritten because the tag is immutable.")

    blocked = _error(lambda: _push(ecr, name, second, TAG))
    assert blocked == ("ImageTagAlreadyExistsException", taken), (
        f"overwriting the immutable tag answered {blocked!r}")

    out = ecr.batch_delete_image(repositoryName=name, imageIds=[{"imageTag": TAG}])
    assert (out["failures"], out["imageIds"]) == ([], [{"imageDigest": d1, "imageTag": TAG}]), (
        f"BatchDeleteImage of the immutable tag answered {out['imageIds']!r} / {out['failures']!r}")
    freed = _error(lambda: ecr.describe_images(repositoryName=name, imageIds=[{"imageTag": TAG}]))
    assert freed == ("ImageNotFoundException",
                     f"The image with imageId {{imageDigest:'null', imageTag:'{TAG}'}} does not exist "
                     f"within the repository with name '{name}' in the registry with id "
                     f"'{ctx.account}'"), f"the deleted tag still resolves: {freed!r}"

    d2 = _push(ecr, name, second, TAG)
    assert d2 == second["digest"], f"the freed tag took digest {d2!r}, expected {second['digest']!r}"
    now = ecr.describe_images(repositoryName=name, imageIds=[{"imageTag": TAG}])["imageDetails"]
    assert [(d["imageDigest"], d["imageTags"]) for d in now] == [(d2, [TAG])], (
        f"the tag should now resolve to the second manifest only: {now!r}")
    listed = sorted((i.get("imageTag"), i["imageDigest"]) for i in
                    ecr.list_images(repositoryName=name)["imageIds"])
    assert listed == [(TAG, d2)], f"the first image had only that tag and must be gone: {listed!r}"

    rebound = _error(lambda: _push(ecr, name, first, TAG))
    assert rebound == ("ImageTagAlreadyExistsException", taken), (
        f"the new binding must be immutable too; pushing the first manifest back answered {rebound!r}")


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; a success fails the check."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; it must be refused")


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


def _sha(blob: bytes) -> str:
    return "sha256:" + hashlib.sha256(blob).hexdigest()


def _image_blobs(entrypoint: str) -> dict:
    """A one-layer schema-2 image built in memory; the entrypoint makes the manifest distinct."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        data = b"hello\n"
        info = tarfile.TarInfo("hello.txt")
        info.size, info.mtime = len(data), 0
        tf.addfile(info, io.BytesIO(data))
    raw = buf.getvalue()
    layer = gzip.compress(raw, mtime=0)
    config = json.dumps({"architecture": "amd64", "os": "linux",
                         "config": {"Entrypoint": [entrypoint]},
                         "rootfs": {"type": "layers", "diff_ids": [_sha(raw)]}},
                        separators=(",", ":")).encode()
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": len(config), "digest": _sha(config)},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": len(layer), "digest": _sha(layer)}]}, separators=(",", ":"))
    return {"layer": layer, "config": config, "manifest": manifest,
            "digest": _sha(manifest.encode())}


def _push(ecr, repo: str, blobs: dict, tag: str) -> str:
    """Upload whichever blobs the repository lacks, put the manifest under ``tag``; return its digest."""
    have = {layer["layerDigest"] for layer in ecr.batch_check_layer_availability(
        repositoryName=repo, layerDigests=[_sha(blobs["layer"]), _sha(blobs["config"])])["layers"]
        if layer["layerAvailability"] == "AVAILABLE"}
    for blob in (blobs["layer"], blobs["config"]):
        if _sha(blob) in have:
            continue  # re-uploading a present blob raises LayerAlreadyExistsException
        uid = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
        ecr.upload_layer_part(repositoryName=repo, uploadId=uid, partFirstByte=0,
                              partLastByte=len(blob) - 1, layerPartBlob=blob)
        ecr.complete_layer_upload(repositoryName=repo, uploadId=uid, layerDigests=[_sha(blob)])
    put = ecr.put_image(repositoryName=repo, imageManifest=blobs["manifest"], imageTag=tag)
    return put["image"]["imageId"]["imageDigest"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
