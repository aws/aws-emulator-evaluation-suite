"""manifest-copied-to-another-repository-is-refused-until-its-layer-is-pushed-there."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "manifest-copied-to-another-repository-is-refused-until-its-layer-is-pushed-there"
GROUP = "image-retag"
SERVICES = ["ecr"]

_TAGS = [{"Key": "sim2real", "Value": "ecsnrt"}, {"Key": "sim2real:managed", "Value": "true"}]
PUSHED = "dev_build_service_main"
REFERENCED = "dev_build_service_latest"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Layers are scoped to a repository: putting a manifest read from one repository into another is
    refused for the layer the target lacks, and once that layer is pushed there it lands on the same digest.
    """
    ecr = ctx.client("ecr")
    source, target = _repo(ctx, ecr), _repo(ctx, ecr)
    blobs = _image_blobs()
    digest = _push(ecr, source, blobs, PUSHED)
    copied = ecr.batch_get_image(repositoryName=source, imageIds=[{"imageTag": PUSHED}])
    assert copied["failures"] == [] and len(copied["images"]) == 1, f"BatchGetImage answered {copied!r}"
    manifest = copied["images"][0]["imageManifest"]

    _upload_blob(ecr, target, blobs["config"])  # break exactly one thing: the layer stays behind
    layer = _sha(blobs["layer"])
    refused = _error(lambda: ecr.put_image(repositoryName=target, imageManifest=manifest,
                                           imageTag=REFERENCED))
    assert refused == ("LayersNotFoundException",
                       f"Layers with digests '[{layer}]' required for pushing image into repository "
                       f"with name '{target}' in the registry with id '{ctx.account}' do not exist"), (
        f"putting the copied manifest where its layer is missing answered {refused!r}")
    empty = ecr.list_images(repositoryName=target)["imageIds"]
    assert empty == [], f"the refused put left images in the target repository: {empty!r}"

    _upload_blob(ecr, target, blobs["layer"])
    put = ecr.put_image(repositoryName=target, imageManifest=manifest, imageTag=REFERENCED)
    assert put["image"]["imageId"] == {"imageDigest": digest, "imageTag": REFERENCED}, (
        f"the restored put answered {put['image']['imageId']!r}, expected digest {digest!r}")
    landed = ecr.describe_images(repositoryName=target, imageIds=[{"imageTag": REFERENCED}])
    assert [d["imageDigest"] for d in landed["imageDetails"]] == [digest], (
        f"the target tag resolves to {landed['imageDetails']!r}, expected {digest!r}")
    kept = sorted((i.get("imageTag"), i["imageDigest"]) for i in
                  ecr.list_images(repositoryName=source)["imageIds"])
    assert kept == [(PUSHED, digest)], f"the source repository changed: {kept!r}"


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; a success fails the check."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; it must be refused")


def _repo(ctx, ecr) -> str:
    """A tagged repository; force-deleted on cleanup, where a failed delete raises."""
    name = ctx.unique_name("sim2real-ecsnrt-repo-")
    ecr.create_repository(repositoryName=name, tags=list(_TAGS))

    def _drop() -> None:
        try:
            ecr.delete_repository(repositoryName=name, force=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
                raise

    ctx.on_cleanup(_drop)
    return name


def _sha(blob: bytes) -> str:
    return "sha256:" + hashlib.sha256(blob).hexdigest()


def _image_blobs() -> dict:
    """A one-layer schema-2 image built in memory: layer, config and the manifest tying them."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        data = b"hello\n"
        info = tarfile.TarInfo("hello.txt")
        info.size, info.mtime = len(data), 0
        tf.addfile(info, io.BytesIO(data))
    raw = buf.getvalue()
    layer = gzip.compress(raw, mtime=0)
    config = json.dumps({"architecture": "amd64", "os": "linux",
                         "rootfs": {"type": "layers", "diff_ids": [_sha(raw)]}},
                        separators=(",", ":")).encode()
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": len(config), "digest": _sha(config)},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": len(layer), "digest": _sha(layer)}]}, separators=(",", ":"))
    return {"layer": layer, "config": config, "manifest": manifest}


def _upload_blob(ecr, repo: str, blob: bytes) -> str:
    uid = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=uid, partFirstByte=0,
                          partLastByte=len(blob) - 1, layerPartBlob=blob)
    done = ecr.complete_layer_upload(repositoryName=repo, uploadId=uid, layerDigests=[_sha(blob)])
    assert done["layerDigest"] == _sha(blob), f"CompleteLayerUpload recorded {done['layerDigest']!r}"
    return done["layerDigest"]


def _push(ecr, repo: str, blobs: dict, tag: str) -> str:
    """Upload the layer and config, put the manifest under ``tag``; return the digest ECR assigned."""
    _upload_blob(ecr, repo, blobs["layer"])
    _upload_blob(ecr, repo, blobs["config"])
    put = ecr.put_image(repositoryName=repo, imageManifest=blobs["manifest"], imageTag=tag)
    digest = put["image"]["imageId"]["imageDigest"]
    assert digest == _sha(blobs["manifest"].encode()), f"the push recorded digest {digest!r}"
    return digest


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
