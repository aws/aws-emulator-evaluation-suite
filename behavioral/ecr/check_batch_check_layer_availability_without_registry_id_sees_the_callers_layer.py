"""batch-check-layer-availability-without-registry-id-sees-the-callers-layer."""
from __future__ import annotations

import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-check-layer-availability-without-registry-id-sees-the-callers-layer"
GROUP = "default-registry"
SERVICES = ["ecr"]


def _drop_repository(ecr, name: str) -> None:
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


def _availability(answer: dict) -> tuple[dict, dict]:
    """Per-digest layer rows and failure codes of one BatchCheckLayerAvailability answer."""
    layers = {row["layerDigest"]: row for row in answer["layers"]}
    failures = {row["layerDigest"]: row["failureCode"] for row in answer["failures"]}
    return layers, failures


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A layer pushed with no registryId is AVAILABLE, at its uploaded size, to a check that also
    omits registryId and to one naming the caller's account; a digest never pushed is UNAVAILABLE.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_BatchCheckLayerAvailability.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-bcla-").lower()
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=repo: _drop_repository(ecr, n))

    blob = f"layer bytes written for {repo}\n".encode() * 64
    pushed = "sha256:" + hashlib.sha256(blob).hexdigest()
    never = "sha256:" + hashlib.sha256(blob + b"!").hexdigest()

    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    assert re.fullmatch(r"[0-9a-f-]{8,}", upload), f"uploadId has an unexpected shape: {upload!r}"
    part = ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload, partFirstByte=0,
        partLastByte=len(blob) - 1, layerPartBlob=blob,
    )
    assert part["lastByteReceived"] == len(blob) - 1, (
        f"UploadLayerPart acknowledged byte {part['lastByteReceived']!r}, sent {len(blob) - 1}"
    )
    done = ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[pushed])
    assert done["layerDigest"] == pushed, (
        f"CompleteLayerUpload named digest {done['layerDigest']!r}, the bytes hash to {pushed!r}"
    )

    for label, answer in (
        ("without registryId", ecr.batch_check_layer_availability(
            repositoryName=repo, layerDigests=[pushed, never])),
        ("with the caller's registryId", ecr.batch_check_layer_availability(
            registryId=ctx.account, repositoryName=repo, layerDigests=[pushed, never])),
    ):
        layers, failures = _availability(answer)
        assert set(layers) == {pushed, never} and failures == {}, (
            f"{label}: layers for {sorted(layers)!r} and failures {failures!r}; expected a row per digest"
        )
        row = layers[pushed]
        assert row["layerAvailability"] == "AVAILABLE", (
            f"{label}: pushed layer availability {row['layerAvailability']!r}"
        )
        assert row["layerSize"] == len(blob), (
            f"{label}: layerSize {row['layerSize']!r}, uploaded {len(blob)} bytes"
        )
        assert layers[never]["layerAvailability"] == "UNAVAILABLE", (
            f"{label}: the digest never pushed answered {layers[never]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
