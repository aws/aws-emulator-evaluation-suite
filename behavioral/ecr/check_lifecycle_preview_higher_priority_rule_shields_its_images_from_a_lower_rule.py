"""lifecycle-preview-higher-priority-rule-shields-its-images-from-a-lower-rule."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-preview-higher-priority-rule-shields-its-images-from-a-lower-rule"
GROUP = "lifecycle"
SERVICES = ["ecr"]

_MEDIA = "application/vnd.oci.image.manifest.v1+json"
_PREVIEW_BUDGET_S = 240.0
# (name, tags), oldest push first.
_IMAGES = (
    ("one", ("gold-1", "alpha-1")),
    ("two", ("gold-2", "alpha-2")),
    ("three", ("alpha-3",)),
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _hash(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _blob(ecr, repo: str, data: bytes) -> str:
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(data) - 1, layerPartBlob=data)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[_hash(data)])
    return _hash(data)


def _image(ecr, repo: str, name: str) -> str:
    """Upload a one-file image named ``name`` and return its manifest text."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        text = f"image {name}\n".encode()
        entry = tarfile.TarInfo(f"srv/{name}")
        entry.size = len(text)
        entry.mtime = 0
        tar.addfile(entry, io.BytesIO(text))
    layer = gzip.compress(raw.getvalue(), mtime=0)
    cfg = json.dumps({"architecture": "amd64", "os": "linux",
                      "rootfs": {"type": "layers", "diff_ids": [_hash(raw.getvalue())]}}).encode()
    return json.dumps({
        "schemaVersion": 2,
        "mediaType": _MEDIA,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                   "size": len(cfg), "digest": _blob(ecr, repo, cfg)},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "size": len(layer), "digest": _blob(ecr, repo, layer)}],
    })


def _rule(priority: int, pattern: str) -> dict:
    return {
        "rulePriority": priority,
        "description": f"keep the newest {pattern} image",
        "selection": {"tagStatus": "tagged", "tagPatternList": [pattern],
                      "countType": "imageCountMoreThan", "countNumber": 1},
        "action": {"type": "expire"},
    }


def _preview(ctx, ecr, repo: str, rules: list[dict]) -> dict[str, int]:
    """Run a preview of ``rules`` and return {expired digest: appliedRulePriority}."""
    ecr.start_lifecycle_policy_preview(
        repositoryName=repo, lifecyclePolicyText=json.dumps({"rules": rules})
    )
    left = ctx.time_left()
    budget = _PREVIEW_BUDGET_S if left is None else min(_PREVIEW_BUDGET_S, left - 60.0)
    deadline = time.monotonic() + budget
    while True:
        pages = ecr.get_paginator("get_lifecycle_policy_preview").paginate(repositoryName=repo)
        status, results = None, []
        for page in pages:
            status = page["status"]
            results.extend(page.get("previewResults", []))
        if status == "COMPLETE":
            for r in results:
                assert r["action"]["type"] == "EXPIRE", f"preview result action {r['action']!r}"
            return {r["imageDigest"]: r["appliedRulePriority"] for r in results}
        assert status in ("IN_PROGRESS", "COMPLETE"), f"preview ended in status {status!r}"
        if time.monotonic() >= deadline:
            raise AssertionError(f"preview still {status!r} after {budget:.0f}s")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An image matching a higher-priority rule's tags is never expired by a lower-priority rule:
    swapping two rules' priorities changes which images a lifecycle preview expires.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/LifecyclePolicies.html
    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/lifecycle_policy_examples.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-behav-lcprio-")
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=repo, force=True),
        "RepositoryNotFoundException",
    ))

    digests: dict[str, str] = {}
    last_pushed = None
    for name, image_tags in _IMAGES:
        manifest = _image(ecr, repo, name)
        if last_pushed is not None:
            # fixed-wait: lifecycle counts order images by push time, at one-second resolution
            time.sleep(1.5)
        for t in image_tags:
            ecr.put_image(repositoryName=repo, imageManifest=manifest,
                          imageManifestMediaType=_MEDIA, imageTag=t)
        digests[name] = _hash(manifest.encode())
        pushed = ecr.describe_images(
            repositoryName=repo, imageIds=[{"imageDigest": digests[name]}]
        )["imageDetails"][0]["imagePushedAt"]
        assert last_pushed is None or pushed > last_pushed, (
            f"image {name} was pushed after its predecessor but reports pushedAt {pushed!r} "
            f"not later than {last_pushed!r}"
        )
        last_pushed = pushed

    gold_first = _preview(ctx, ecr, repo, [_rule(1, "gold*"), _rule(2, "alpha*")])
    assert gold_first == {digests["one"]: 1}, (
        "with gold* at priority 1 the preview should expire only image one (by rule 1), since "
        f"image two matches the gold rule's tags; got {gold_first!r} for images {digests!r}"
    )

    alpha_first = _preview(ctx, ecr, repo, [_rule(2, "gold*"), _rule(1, "alpha*")])
    assert alpha_first == {digests["one"]: 1, digests["two"]: 1}, (
        "with alpha* at priority 1 the preview should expire images one and two, both by "
        f"rule 1; got {alpha_first!r} for images {digests!r}"
    )

    remaining = {
        d["imageDigest"]
        for page in ecr.get_paginator("describe_images").paginate(repositoryName=repo)
        for d in page["imageDetails"]
    }
    assert remaining == set(digests.values()), (
        f"a preview expired real images: {len(remaining)} of {len(digests)} remain"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
