"""ecsnrt-describe-images-for-unpushed-referenced-tags-rejected."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile

from behavioral_harness import tags

CHECK = "ecsnrt-describe-images-for-unpushed-referenced-tags-rejected"
GROUP = "image-lookup"
SERVICES = ["ecr"]

#: The one tag pushed, and the two never-pushed tags a task definition references.
PUSHED = "dev_build_service_main"
REFERENCED = ("dev_build_service_latest", "dev_build_sidecar_latest")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """With one tag pushed, DescribeImages raises ImageNotFoundException for each unpushed tag,
    BatchGetImage reports them as per-item ImageNotFound failures while returning the pushed
    manifest verbatim, and ListImages enumerates only the pushed tag."""
    ecr = ctx.client("ecr")
    repo = _repo(ctx)["repositoryName"]
    blobs = _image_blobs()
    digest = _push(ctx, repo, blobs, PUSHED)
    assert digest == blobs["digest"], f"PutImage assigned {digest!r}, the manifest's digest is {blobs['digest']!r}"

    listed = _tags_in(ctx, repo)
    assert listed == [(PUSHED, digest)], f"ListImages enumerates {listed!r}, expected only [({PUSHED!r}, {digest!r})]"

    for tag in REFERENCED:
        err = _error(lambda t=tag: ecr.describe_images(repositoryName=repo, imageIds=[{"imageTag": t}]))
        want = ("ImageNotFoundException",
                f"The image with imageId {{imageDigest:'null', imageTag:'{tag}'}} does not exist "
                f"within the repository with name '{repo}' in the registry with id '{ctx.account}'")
        assert err == want, f"DescribeImages({tag!r}) returned {err!r}, expected {want!r}"

    got = ecr.batch_get_image(repositoryName=repo, imageIds=[{"imageTag": t} for t in (*REFERENCED, PUSHED)])
    fails = sorted((f["imageId"].get("imageTag"), f["failureCode"]) for f in got["failures"])
    assert fails == sorted((t, "ImageNotFound") for t in REFERENCED), f"BatchGetImage failures are {fails!r}"
    imgs = got["images"]
    assert len(imgs) == 1, f"BatchGetImage returned {len(imgs)} images, expected the one pushed tag"
    assert imgs[0]["imageId"] == {"imageDigest": digest, "imageTag": PUSHED}, f"the image id is {imgs[0]['imageId']!r}"
    assert imgs[0]["imageManifest"] == blobs["manifest"], "BatchGetImage did not return the pushed manifest verbatim"

    # Positive control on the single read: the pushed tag describes.
    det = ecr.describe_images(repositoryName=repo, imageIds=[{"imageTag": PUSHED}])["imageDetails"]
    assert [d["imageTags"] for d in det] == [[PUSHED]], f"DescribeImages({PUSHED!r}) returned {det!r}"


def _repo(ctx, **kwargs) -> dict:
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-ecsnrt-repo-")
    repo = ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": "true"}],
                                 **kwargs)["repository"]
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=name, force=True))
    return repo


def _image_blobs(entrypoint: str = "/nonexistent") -> dict:
    """A minimal single-layer image built in memory: the layer (gzipped tar of one file), the image
    config naming the layer's diff id, and the schema-2 manifest tying the two together."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        data = b"hello\n"
        info = tarfile.TarInfo("hello.txt")
        info.size, info.mtime = len(data), 0
        tf.addfile(info, io.BytesIO(data))
    raw = buf.getvalue()
    layer = gzip.compress(raw, mtime=0)
    config = json.dumps({"architecture": "amd64", "os": "linux", "config": {"Entrypoint": [entrypoint]},
                         "rootfs": {"type": "layers", "diff_ids": [_sha(raw)]}}, separators=(",", ":")).encode()
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json", "size": len(config),
                   "digest": _sha(config)},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "size": len(layer),
                    "digest": _sha(layer)}],
    }, separators=(",", ":"))
    return {"layer": layer, "config": config, "manifest": manifest, "digest": _sha(manifest.encode())}


def _sha(blob: bytes) -> str:
    return "sha256:" + hashlib.sha256(blob).hexdigest()


def _push(ctx, repo: str, blobs: dict, tag: str) -> str:
    """Upload missing blobs through the ECR layer API, put the manifest under `tag`, and return the
    digest ECR assigned."""
    ecr = ctx.client("ecr")
    have = {l["layerDigest"] for l in ecr.batch_check_layer_availability(
        repositoryName=repo, layerDigests=[_sha(blobs["layer"]), _sha(blobs["config"])])["layers"]
        if l["layerAvailability"] == "AVAILABLE"}
    for blob in (blobs["layer"], blobs["config"]):
        if _sha(blob) in have:
            continue  # re-uploading a present blob raises LayerAlreadyExistsException
        uid = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
        ecr.upload_layer_part(repositoryName=repo, uploadId=uid, partFirstByte=0,
                              partLastByte=len(blob) - 1, layerPartBlob=blob)
        done = ecr.complete_layer_upload(repositoryName=repo, uploadId=uid, layerDigests=[_sha(blob)])
        assert done["layerDigest"] == _sha(blob), (
            f"CompleteLayerUpload recorded {done['layerDigest']!r} for a blob whose digest is {_sha(blob)!r}"
        )
    put = ecr.put_image(repositoryName=repo, imageManifest=blobs["manifest"], imageTag=tag)["image"]
    return put["imageId"]["imageDigest"]


def _tags_in(ctx, repo: str) -> list:
    ids = []
    for page in ctx.client("ecr").get_paginator("list_images").paginate(repositoryName=repo):
        ids.extend(page["imageIds"])
    return sorted((i.get("imageTag"), i["imageDigest"]) for i in ids)


def _error(fn) -> tuple:
    """(code, message) of the AWS error fn() raises; a success raises AssertionError."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _error_code(fn) -> str:
    """The AWS error code fn() raises; a success raises AssertionError."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
