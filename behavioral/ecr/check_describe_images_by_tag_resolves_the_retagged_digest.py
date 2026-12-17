"""describe-images-by-tag-resolves-the-retagged-digest."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-images-by-tag-resolves-the-retagged-digest"
GROUP = "image-metadata"
SERVICES = ["ecr"]

UPLOAD_ID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _push_blob(ecr, repo: str, data: bytes) -> dict:
    """One-part layer upload; returns the descriptor fields for a manifest."""
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    assert isinstance(upload, str) and UPLOAD_ID.fullmatch(upload), (
        f"InitiateLayerUpload answered an uploadId that is not a UUID: {type(upload).__name__} "
        f"of length {len(upload) if isinstance(upload, str) else 'n/a'}"
    )
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(data) - 1, layerPartBlob=data)
    digest = _sha(data)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return {"size": len(data), "digest": digest}


def _drop_repo(ecr, name: str) -> None:
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """DescribeImages by imageTag resolves each tag of a retagged manifest to the one digest of its
    bytes, and once one tag is removed that tag is refused ImageNotFoundException."""
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-ecr-bytag-").lower()
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _drop_repo(ecr, repo))

    layer = _push_blob(ecr, repo, f"layer bytes for {repo}\n".encode())
    config_doc = {"architecture": "amd64", "os": "linux",
                  "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]}}
    config = _push_blob(ecr, repo, json.dumps(config_doc).encode())
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json", **config},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", **layer}],
    })
    want = _sha(manifest.encode())

    first = ecr.put_image(repositoryName=repo, imageManifest=manifest, imageTag="build-1")
    assert first["image"]["imageId"]["imageDigest"] == want, (
        f"PutImage named digest {first['image']['imageId']['imageDigest']!r}, the bytes hash to {want!r}"
    )
    ecr.put_image(repositoryName=repo, imageManifest=manifest, imageTag="release")

    by_one = ecr.describe_images(repositoryName=repo, imageIds=[{"imageTag": "build-1"}])
    details = by_one["imageDetails"]
    assert [d["imageDigest"] for d in details] == [want], (
        f"describing tag build-1 answered digests {[d['imageDigest'] for d in details]!r}, expected [{want!r}]"
    )
    assert sorted(details[0]["imageTags"]) == ["build-1", "release"], (
        f"the image described by one tag lists tags {details[0]['imageTags']!r}"
    )

    by_both = ecr.describe_images(
        repositoryName=repo, imageIds=[{"imageTag": "build-1"}, {"imageTag": "release"}]
    )["imageDetails"]
    assert {d["imageDigest"] for d in by_both} == {want}, (
        f"describing both tags answered digests {[d['imageDigest'] for d in by_both]!r}"
    )
    assert len(by_both) == 1, f"two tags of one image described {len(by_both)} entries"

    removed = ecr.batch_delete_image(repositoryName=repo, imageIds=[{"imageTag": "build-1"}])
    assert removed["failures"] == [], f"untagging build-1 reported failures {removed['failures']!r}"

    got = _refusal(lambda: ecr.describe_images(repositoryName=repo, imageIds=[{"imageTag": "build-1"}]))
    expected = (
        "ImageNotFoundException",
        f"The image with imageId {{imageDigest:'null', imageTag:'build-1'}} does not exist within "
        f"the repository with name '{repo}' in the registry with id '{ctx.account}'",
    )
    assert got == expected, f"describing the removed tag answered {got!r}, expected {expected!r}"

    # Both views of an untag converge; poll the remaining tag and the digest to one tag each.
    deadline = time.monotonic() + 60
    while True:
        kept = ecr.describe_images(repositoryName=repo, imageIds=[{"imageTag": "release"}])["imageDetails"]
        by_tag = [(d["imageDigest"], sorted(d.get("imageTags", []))) for d in kept]
        by_digest = ecr.describe_images(
            repositoryName=repo, imageIds=[{"imageDigest": want}]
        )["imageDetails"]
        listed = [sorted(d.get("imageTags", [])) for d in by_digest]
        if by_tag == [(want, ["release"])] and listed == [["release"]]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"60 s after the untag, describing tag release lists {by_tag!r} and describing "
                f"by digest lists tags {listed!r}; expected one image tagged ['release'] in each"
            )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
