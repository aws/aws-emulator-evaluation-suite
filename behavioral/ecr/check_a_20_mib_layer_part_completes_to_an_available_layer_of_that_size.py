"""a-20-mib-layer-part-completes-to-an-available-layer-of-that-size."""
from __future__ import annotations

import hashlib
import random
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "a-20-mib-layer-part-completes-to-an-available-layer-of-that-size"
GROUP = "layer-upload"
SERVICES = ["ecr"]

# The largest layerPartBlob UploadLayerPart accepts: 20971520 bytes.
_PART_BYTES = 20 * 1024 * 1024
_UPLOAD_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _remove_repository(ecr, name):
    """Force-delete the repository and wait until DescribeRepositories no longer finds it."""
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "RepositoryNotFoundException":
            return
        raise
    for _ in range(30):
        try:
            ecr.describe_repositories(repositoryNames=[name])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RepositoryNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"repository {name!r} still listed a minute after its force delete")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """One UploadLayerPart of the full 20 MiB part size completes to a layer whose digest is the
    sha256 of those bytes, and BatchCheckLayerAvailability reports it AVAILABLE at that size.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_UploadLayerPart.html
    """
    # A 20 MiB part travels base64-encoded in the JSON body, so give the send room.
    ecr = ctx.client("ecr", config=Config(read_timeout=300, connect_timeout=30))
    repo = ctx.unique_name("sim2real-ecr-bigpart-")
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _remove_repository(ecr, repo))

    blob = random.Random(repo).randbytes(_PART_BYTES)
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()

    started = ecr.initiate_layer_upload(repositoryName=repo)
    upload_id = started["uploadId"]
    assert _UPLOAD_ID.fullmatch(upload_id), f"uploadId {upload_id!r} is not a lowercase UUID"

    part = ecr.upload_layer_part(
        repositoryName=repo,
        uploadId=upload_id,
        partFirstByte=0,
        partLastByte=_PART_BYTES - 1,
        layerPartBlob=blob,
    )
    got = (part["registryId"], part["repositoryName"], part["uploadId"], part["lastByteReceived"])
    want = (ctx.account, repo, upload_id, _PART_BYTES - 1)
    assert got == want, (
        f"UploadLayerPart of {_PART_BYTES} bytes answered (registryId, repositoryName, uploadId, "
        f"lastByteReceived) {got!r}, expected {want!r}"
    )

    done = ecr.complete_layer_upload(
        repositoryName=repo, uploadId=upload_id, layerDigests=[digest]
    )
    got = (done["repositoryName"], done["uploadId"], done["layerDigest"])
    assert got == (repo, upload_id, digest), (
        f"CompleteLayerUpload answered (repositoryName, uploadId, layerDigest) {got!r}, "
        f"expected {(repo, upload_id, digest)!r}"
    )

    found = ecr.batch_check_layer_availability(repositoryName=repo, layerDigests=[digest])
    assert found["failures"] == [], f"BatchCheckLayerAvailability failures: {found['failures']!r}"
    layers = [(x["layerDigest"], x["layerAvailability"], x["layerSize"]) for x in found["layers"]]
    assert layers == [(digest, "AVAILABLE", _PART_BYTES)], (
        f"BatchCheckLayerAvailability reported {layers!r}, expected "
        f"{[(digest, 'AVAILABLE', _PART_BYTES)]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
