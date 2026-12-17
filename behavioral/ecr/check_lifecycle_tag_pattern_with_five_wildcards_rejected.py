"""lifecycle-tag-pattern-with-five-wildcards-rejected."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-tag-pattern-with-five-wildcards-rejected"
GROUP = "lifecycle-policy"
SERVICES = ["ecr"]

_MANIFEST_V2 = "application/vnd.docker.distribution.manifest.v2+json"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _upload_blob(ecr, repo: str, data: bytes) -> str:
    digest = _sha(data)
    upload = ecr.initiate_layer_upload(repositoryName=repo)
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload["uploadId"], partFirstByte=0,
                          partLastByte=len(data) - 1, layerPartBlob=data)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload["uploadId"],
                              layerDigests=[digest])
    return digest


def _push(ecr, repo: str, tag: str) -> str:
    """Push a one-layer image whose only file names its tag; returns the manifest digest."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        body = f"lifecycle selection sample {tag}\n".encode()
        info = tarfile.TarInfo(name="sample.txt")
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body))
    layer = gzip.compress(raw.getvalue(), mtime=0)
    config = json.dumps({
        "architecture": "amd64", "os": "linux", "config": {},
        "rootfs": {"type": "layers", "diff_ids": [_sha(raw.getvalue())]},
    }).encode()
    layer_digest = _upload_blob(ecr, repo, layer)
    config_digest = _upload_blob(ecr, repo, config)
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": _MANIFEST_V2,
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": len(config), "digest": config_digest},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": len(layer), "digest": layer_digest}],
    })
    ecr.put_image(repositoryName=repo, imageManifest=manifest,
                  imageManifestMediaType=_MANIFEST_V2, imageTag=tag)
    return _sha(manifest.encode())


def _policy(pattern: str) -> str:
    return json.dumps({"rules": [{
        "rulePriority": 1,
        "description": "keep one release image matching the pattern",
        "selection": {"tagStatus": "tagged", "tagPatternList": [pattern],
                      "countType": "imageCountMoreThan", "countNumber": 1},
        "action": {"type": "expire"},
    }]})


def _preview(ecr, repo: str, budget_s: float) -> dict:
    """Run a lifecycle preview of the stored policy and poll it to COMPLETE."""
    ecr.start_lifecycle_policy_preview(repositoryName=repo)
    deadline = time.monotonic() + budget_s
    while True:
        got = ecr.get_lifecycle_policy_preview(repositoryName=repo)
        if got["status"] == "COMPLETE":
            return got
        assert got["status"] == "IN_PROGRESS", f"preview ended as {got['status']!r}, not COMPLETE"
        assert time.monotonic() < deadline, f"preview still {got['status']!r} after {budget_s}s"
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A lifecycle tag pattern holds at most four wildcards: four select images in a preview,
    a fifth is refused and leaves the stored policy as it was.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/lifecycle_policy_parameters.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-lcwild-")
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))

    four = "rel*a*b*c*d"
    ecr.put_lifecycle_policy(repositoryName=repo, lifecyclePolicyText=_policy(four))
    stored = json.loads(ecr.get_lifecycle_policy(repositoryName=repo)["lifecyclePolicyText"])
    got_pattern = stored["rules"][0]["selection"]["tagPatternList"]
    assert got_pattern == [four], f"stored tagPatternList is {got_pattern!r}, expected {[four]!r}"

    matching = {
        _push(ecr, repo, "rel-1a-1b-1c-1d"): "rel-1a-1b-1c-1d",
        _push(ecr, repo, "rel-2a-2b-2c-2d"): "rel-2a-2b-2c-2d",
    }
    other = _push(ecr, repo, "keep-only-this")

    five = "rel*a*b*c*d*"
    refused = _refusal(
        lambda: ecr.put_lifecycle_policy(repositoryName=repo, lifecyclePolicyText=_policy(five))
    )
    assert refused == (
        "InvalidParameterException",
        "Invalid parameter at 'LifecyclePolicyText' failed to satisfy constraint: "
        "'Lifecycle policy validation failure: Invalid tag pattern provided. "
        "Total number of * must not exceed 4'",
    ), f"a five-wildcard tag pattern was answered {refused!r}"

    after = json.loads(ecr.get_lifecycle_policy(repositoryName=repo)["lifecyclePolicyText"])
    assert after == stored, f"the refused put changed the stored policy to {after!r}"

    preview = _preview(ecr, repo, min(240.0, (ctx.time_left() or 900.0) - 60))
    expired = {r["imageDigest"]: r for r in preview["previewResults"]}
    assert len(expired) == 1 and set(expired) <= set(matching), (
        f"the four-wildcard rule should expire exactly one of the two matching images; "
        f"preview named tags {[r.get('imageTags') for r in expired.values()]!r}"
    )
    assert other not in expired, "the image whose tag does not match the pattern was expired"
    only = next(iter(expired.values()))
    assert only["imageTags"] == [matching[only["imageDigest"]]], (
        f"the expired image carries tags {only['imageTags']!r}, "
        f"expected {[matching[only['imageDigest']]]!r}"
    )
    assert only["action"] == {"type": "EXPIRE"}, f"preview action was {only['action']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
