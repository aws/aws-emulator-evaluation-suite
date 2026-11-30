"""untagged-image-alone-keeps-a-repository-non-empty-for-delete-without-force."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untagged-image-alone-keeps-a-repository-non-empty-for-delete-without-force"
GROUP = "negative-boundary"
SERVICES = ["ecr"]

_TAGS = [{"Key": "sim2real", "Value": "ecsdeploy"}, {"Key": "sim2real:managed", "Value": "true"}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An image with no tag still makes a repository non-empty: a plain DeleteRepository is refused
    while ListImages shows no tagged image, and succeeds once BatchDeleteImage removes the digest.
    """
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-ecsdeploy-repo-")
    ecr.create_repository(repositoryName=name, tags=list(_TAGS))
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=name, force=True),
                             "RepositoryNotFoundException"))

    # Positive control: a plain delete of this same, still-empty repository succeeds outright, so
    # the refusal below is attributable to the untagged image, not to delete being broken outright.
    control = ecr.delete_repository(repositoryName=name)["repository"]
    assert control["repositoryName"] == name, f"the empty-repository delete answered {control!r}"
    control_gone = _error(lambda: ecr.describe_repositories(repositoryNames=[name]))
    assert control_gone == ("RepositoryNotFoundException",
                            f"The repository with name '{name}' does not exist in the registry with "
                            f"id '{ctx.account}'"), f"describing the control delete answered {control_gone!r}"
    ecr.create_repository(repositoryName=name, tags=list(_TAGS))

    digest = _push_untagged(ecr, name)

    tagged = ecr.list_images(repositoryName=name, filter={"tagStatus": "TAGGED"})["imageIds"]
    untagged = ecr.list_images(repositoryName=name, filter={"tagStatus": "UNTAGGED"})["imageIds"]
    assert tagged == [], f"no tag was pushed, yet ListImages(TAGGED) returned {tagged!r}"
    assert [i["imageDigest"] for i in untagged] == [digest], (
        f"ListImages(UNTAGGED) should hold exactly the pushed digest, got {untagged!r}")

    refused = _error(lambda: ecr.delete_repository(repositoryName=name))
    assert refused == ("RepositoryNotEmptyException",
                       f"The repository with name '{name}' in registry with id '{ctx.account}' "
                       f"cannot be deleted because it still contains images"), (
        f"a plain delete of a repository holding only an untagged image answered {refused!r}")
    still = ecr.describe_repositories(repositoryNames=[name])["repositories"]
    assert [r["repositoryName"] for r in still] == [name], f"the refused delete removed it: {still!r}"
    kept = ecr.describe_images(repositoryName=name, imageIds=[{"imageDigest": digest}])["imageDetails"]
    assert [d["imageDigest"] for d in kept] == [digest], f"the untagged image must survive: {kept!r}"

    out = ecr.batch_delete_image(repositoryName=name, imageIds=[{"imageDigest": digest}])
    assert (out["failures"], [i["imageDigest"] for i in out["imageIds"]]) == ([], [digest]), (
        f"BatchDeleteImage by digest answered {out['imageIds']!r} / {out['failures']!r}")
    deleted = ecr.delete_repository(repositoryName=name)["repository"]
    assert deleted["repositoryName"] == name, f"the identical plain delete answered {deleted!r}"
    gone = _error(lambda: ecr.describe_repositories(repositoryNames=[name]))
    assert gone == ("RepositoryNotFoundException",
                    f"The repository with name '{name}' does not exist in the registry with id "
                    f"'{ctx.account}'"), f"describing the deleted repository answered {gone!r}"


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


def _upload_blob(ecr, repo: str, blob: bytes) -> str:
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(blob) - 1, layerPartBlob=blob)
    done = ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[_sha(blob)])
    assert done["layerDigest"] == _sha(blob), f"CompleteLayerUpload recorded {done['layerDigest']!r}"
    return done["layerDigest"]


def _push_untagged(ecr, repo: str) -> str:
    """Push a one-layer schema-2 image with no tag through the layer API; return its digest."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        data = b"sim2real untagged\n"
        info = tarfile.TarInfo("sim2real.txt")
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
                   "size": len(config), "digest": _upload_blob(ecr, repo, config)},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": len(layer), "digest": _upload_blob(ecr, repo, layer)}]},
        separators=(",", ":"))
    image = ecr.put_image(repositoryName=repo, imageManifest=manifest)["image"]["imageId"]
    assert image == {"imageDigest": _sha(manifest.encode())}, f"the untagged push answered {image!r}"
    return image["imageDigest"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
