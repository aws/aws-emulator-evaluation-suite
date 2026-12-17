"""lifecycle-policy-preview-runs-submitted-text-not-the-stored-policy."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-policy-preview-runs-submitted-text-not-the-stored-policy"
GROUP = "lifecycle-preview"
SERVICES = ["ecr"]


def _rule(count):
    """A one-rule policy keeping at most ``count`` images tagged with the 'build' prefix."""
    return json.dumps({"rules": [{
        "rulePriority": 1,
        "description": f"keep {count} build images",
        "selection": {"tagStatus": "tagged", "tagPrefixList": ["build"],
                      "countType": "imageCountMoreThan", "countNumber": count},
        "action": {"type": "expire"},
    }]})


def _drop_repository(ecr, name):
    def undo():
        try:
            ecr.delete_repository(repositoryName=name, force=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
                raise

    return undo


def _blob(ecr, repo, data):
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(data) - 1, layerPartBlob=data)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return digest


def _image(ecr, repo, tag):
    """Push a distinct one-file image under ``tag``; return its manifest digest."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        text = f"artifact {tag}\n".encode()
        info = tarfile.TarInfo(f"opt/{tag}.txt")
        info.size = len(text)
        tar.addfile(info, io.BytesIO(text))
    plain = buf.getvalue()
    layer = gzip.compress(plain, mtime=0)
    config = json.dumps({"architecture": "amd64", "os": "linux", "config": {},
                         "rootfs": {"type": "layers",
                                    "diff_ids": ["sha256:" + hashlib.sha256(plain).hexdigest()]}}
                        ).encode()
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": len(config), "digest": _blob(ecr, repo, config)},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": len(layer), "digest": _blob(ecr, repo, layer)}],
    })
    out = ecr.put_image(repositoryName=repo, imageManifest=manifest, imageTag=tag)
    return out["image"]["imageId"]["imageDigest"]


def _finished_preview(ecr, repo, budget_s=240.0):
    """Poll GetLifecyclePolicyPreview until it leaves IN_PROGRESS; raise if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        got = ecr.get_lifecycle_policy_preview(repositoryName=repo)
        if got["status"] != "IN_PROGRESS":
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"the preview was still IN_PROGRESS after {budget_s}s: {got!r}")
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """StartLifecyclePolicyPreview echoes the submitted repositoryName, policy text and the
    caller's registry, evaluates that text rather than the stored policy, and with no text falls
    back to the stored one; previews never change the stored policy or expire anything.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/lpp_creation.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-lppsubmit-")
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_drop_repository(ecr, repo))

    builds = {_image(ecr, repo, "build-1"), _image(ecr, repo, "build-2")}
    keeper = _image(ecr, repo, "release-1")
    assert len(builds | {keeper}) == 3, "the three pushed images did not get distinct digests"

    stored_text = _rule(5)
    ecr.put_lifecycle_policy(repositoryName=repo, lifecyclePolicyText=stored_text)
    submitted_text = _rule(1)

    started = ecr.start_lifecycle_policy_preview(repositoryName=repo,
                                                 lifecyclePolicyText=submitted_text)
    echo = (started["registryId"] == ctx.account, started["repositoryName"],
            json.loads(started["lifecyclePolicyText"]))
    assert echo == (True, repo, json.loads(submitted_text)), (
        f"the start response echoed (registry is caller, repository, policy) {echo!r}"
    )
    preview = _finished_preview(ecr, repo)
    assert preview["status"] == "COMPLETE", f"the preview ended {preview['status']!r}"
    assert json.loads(preview["lifecyclePolicyText"]) == json.loads(submitted_text), (
        f"the finished preview reports policy {preview['lifecyclePolicyText']!r}, not the submitted one"
    )
    expiring = {r["imageDigest"] for r in preview["previewResults"]}
    assert len(expiring) == 1 and expiring <= builds, (
        f"the submitted policy keeps one build image, so exactly one of the two builds should "
        f"expire; the preview expires {sorted(expiring)!r}"
    )

    held = ecr.get_lifecycle_policy(repositoryName=repo)["lifecyclePolicyText"]
    assert json.loads(held) == json.loads(stored_text), (
        f"the stored policy became {held!r} after a preview of other text"
    )

    fallback = ecr.start_lifecycle_policy_preview(repositoryName=repo)
    assert json.loads(fallback["lifecyclePolicyText"]) == json.loads(stored_text), (
        f"a preview with no text echoed {fallback['lifecyclePolicyText']!r}, not the stored policy"
    )
    second = _finished_preview(ecr, repo)
    assert second["status"] == "COMPLETE", f"the fallback preview ended {second['status']!r}"
    assert json.loads(second["lifecyclePolicyText"]) == json.loads(stored_text), (
        f"the finished fallback preview reports policy {second['lifecyclePolicyText']!r}, "
        f"not the stored one"
    )
    assert second["previewResults"] == [], (
        f"the stored policy keeps five build images, yet the preview expires "
        f"{[r['imageDigest'] for r in second['previewResults']]!r}"
    )

    pages = ecr.get_paginator("describe_images").paginate(repositoryName=repo)
    present = {d["imageDigest"] for page in pages for d in page["imageDetails"]}
    assert present == builds | {keeper}, (
        f"previews must not expire images; the repository now holds {len(present)} of 3"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
