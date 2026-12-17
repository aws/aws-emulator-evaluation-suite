"""lifecycle-preview-of-submitted-text-evaluates-it-instead-of-the-stored-policy."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-preview-of-submitted-text-evaluates-it-instead-of-the-stored-policy"
GROUP = "lifecycle-policy"
SERVICES = ["ecr"]

TAGS_BY_FAMILY = {"alpha": ("alpha-1", "alpha-2"), "beta": ("beta-1", "beta-2")}


def _rule_text(prefix: str) -> str:
    """A one-rule policy expiring all but the newest image whose tag starts with ``prefix``."""
    return json.dumps({"rules": [{
        "rulePriority": 1,
        "description": f"keep only the newest {prefix} image",
        "selection": {"tagStatus": "tagged", "tagPrefixList": [prefix],
                      "countType": "imageCountMoreThan", "countNumber": 1},
        "action": {"type": "expire"},
    }]})


def _put_blob(ecr, repo, payload: bytes) -> dict:
    digest = "sha256:" + hashlib.sha256(payload).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(payload) - 1, layerPartBlob=payload)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return {"digest": digest, "size": len(payload)}


def _push_tagged(ecr, repo, tag: str) -> str:
    """Push an image with content unique to ``tag``; return its digest."""
    layer = _put_blob(ecr, repo, f"contents of {tag}\n".encode())
    config = _put_blob(ecr, repo, json.dumps(
        {"architecture": "amd64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": []},
         "config": {"Labels": {"image": tag}}}, sort_keys=True).encode())
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json", **config},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", **layer}],
    })
    return ecr.put_image(repositoryName=repo, imageManifest=manifest,
                         imageTag=tag)["image"]["imageId"]["imageDigest"]


def _finished_preview(ecr, repo, budget_s: float) -> dict:
    """Read GetLifecyclePolicyPreview until it reports COMPLETE; any other end state fails."""
    deadline = time.monotonic() + budget_s
    while True:
        preview = ecr.get_lifecycle_policy_preview(repositoryName=repo)
        if preview["status"] == "COMPLETE":
            return preview
        if preview["status"] != "IN_PROGRESS":
            raise AssertionError(f"the preview ended {preview['status']!r}: {preview!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"the preview was still IN_PROGRESS after {budget_s:.0f} s")
        time.sleep(2)


def _drop(ecr, repo) -> None:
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartLifecyclePolicyPreview given lifecyclePolicyText echoes that text and the repository,
    evaluates the submitted rule rather than the repository's stored policy, and leaves both the
    stored policy and every image in place.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_StartLifecyclePolicyPreview.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-behav-ecr-preview-").lower()
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _drop(ecr, repo))

    digests = {tag: _push_tagged(ecr, repo, tag)
               for family in TAGS_BY_FAMILY.values() for tag in family}
    assert len(set(digests.values())) == 4, f"the four pushes shared a digest: {digests!r}"

    stored = _rule_text("alpha")
    ecr.put_lifecycle_policy(repositoryName=repo, lifecyclePolicyText=stored)
    submitted = _rule_text("beta")

    started = ecr.start_lifecycle_policy_preview(repositoryName=repo,
                                                 lifecyclePolicyText=submitted)
    echoed = (started["repositoryName"], started["registryId"], started["lifecyclePolicyText"])
    assert echoed == (repo, ctx.account, submitted), (
        f"StartLifecyclePolicyPreview echoed repository/registry/text {echoed!r}, expected the "
        f"submitted values")
    assert started["status"] in ("IN_PROGRESS", "COMPLETE"), (
        f"a started preview reported status {started['status']!r}")

    left = ctx.time_left()
    preview = _finished_preview(ecr, repo, 180.0 if left is None else max(5.0, min(180.0, left - 60)))
    assert preview["lifecyclePolicyText"] == submitted, (
        f"GetLifecyclePolicyPreview holds text {preview['lifecyclePolicyText']!r}, expected the "
        f"submitted text")

    results = preview["previewResults"]
    expiring = {(tuple(r.get("imageTags", [])), r["imageDigest"]) for r in results}
    beta_ids = {((tag,), digests[tag]) for tag in TAGS_BY_FAMILY["beta"]}
    assert len(results) == 1 and expiring <= beta_ids, (
        f"the preview of the beta rule should expire exactly one beta image, got {results!r}")
    only = results[0]
    assert (only["action"]["type"], only["appliedRulePriority"]) == ("EXPIRE", 1), (
        f"the expiring image carried action/priority {only['action']!r}/"
        f"{only['appliedRulePriority']!r}")
    alpha_digests = {digests[tag] for tag in TAGS_BY_FAMILY["alpha"]}
    assert not alpha_digests & {r["imageDigest"] for r in results}, (
        f"the preview applied the stored alpha rule: {results!r}")
    assert preview["summary"]["expiringImageTotalCount"] == 1, (
        f"preview summary was {preview['summary']!r}")

    # The stored policy is read back re-serialized, so it is compared as a document.
    kept_policy = ecr.get_lifecycle_policy(repositoryName=repo)["lifecyclePolicyText"]
    assert json.loads(kept_policy) == json.loads(stored), (
        f"previewing other text changed the stored policy to {kept_policy!r}")
    present = set()
    for page in ecr.get_paginator("list_images").paginate(repositoryName=repo):
        present.update(i["imageDigest"] for i in page["imageIds"])
    assert present == set(digests.values()), (
        f"a preview must delete nothing; the repository now holds {sorted(present)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
