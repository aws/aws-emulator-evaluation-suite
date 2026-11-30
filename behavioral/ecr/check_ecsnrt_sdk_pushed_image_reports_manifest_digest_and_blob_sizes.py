"""ecsnrt-sdk-pushed-image-reports-manifest-digest-and-blob-sizes."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile

from behavioral_harness import tags

CHECK = "ecsnrt-sdk-pushed-image-reports-manifest-digest-and-blob-sizes"
GROUP = "image-push"
SERVICES = ["ecr"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A layer-API push is recorded under the manifest's sha256, sized as layer plus config, with
    the declared media type; both uploaded blobs are AVAILABLE, a never-uploaded digest is
    UNAVAILABLE."""
    ecr = ctx.client("ecr")
    repo = _repo(ctx)["repositoryName"]
    blobs = _image_blobs()
    digest = _push(ctx, repo, blobs, "dev_build_service_main")
    assert digest == blobs["digest"], f"PutImage assigned {digest!r}, the manifest's sha256 is {blobs['digest']!r}"

    det = ecr.describe_images(repositoryName=repo)["imageDetails"]
    assert len(det) == 1, f"DescribeImages returned {len(det)} images, expected 1"
    d = det[0]
    want_size = len(blobs["layer"]) + len(blobs["config"])
    assert d["imageSizeInBytes"] == want_size, (
        f"imageSizeInBytes is {d['imageSizeInBytes']!r}, expected layer+config = {want_size}"
    )
    assert d["imageManifestMediaType"] == "application/vnd.docker.distribution.manifest.v2+json", (
        f"imageManifestMediaType is {d.get('imageManifestMediaType')!r}"
    )
    assert d["imageDigest"] == digest, f"DescribeImages digest {d['imageDigest']!r} != PutImage digest {digest!r}"

    stranger = "sha256:" + "0" * 64
    avail = ecr.batch_check_layer_availability(
        repositoryName=repo, layerDigests=[_sha(blobs["layer"]), _sha(blobs["config"]), stranger])
    ok = sorted((l["layerDigest"], l["layerAvailability"]) for l in avail["layers"])
    want = sorted([(_sha(blobs["layer"]), "AVAILABLE"), (_sha(blobs["config"]), "AVAILABLE"),
                   (stranger, "UNAVAILABLE")])
    assert ok == want, f"BatchCheckLayerAvailability reported {ok!r}, expected {want!r}"
    # A well-formed digest that was never uploaded is an UNAVAILABLE layer, not a per-item failure.
    assert avail["failures"] == [], f"BatchCheckLayerAvailability reported failures {avail['failures']!r}"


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
