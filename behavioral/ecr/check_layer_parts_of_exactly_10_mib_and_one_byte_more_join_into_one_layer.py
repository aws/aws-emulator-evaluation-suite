"""layer-parts-of-exactly-10-mib-and-one-byte-more-join-into-one-layer."""
from __future__ import annotations

import hashlib
import random
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-parts-of-exactly-10-mib-and-one-byte-more-join-into-one-layer"
GROUP = "layer-upload"
SERVICES = ["ecr"]

_TEN_MIB = 10 * 1024 * 1024


def _drop_repo(ecr, name):
    """Force-delete ``name``, then read until DescribeRepositories reports it missing."""
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise
    for _ in range(30):
        try:
            ecr.describe_repositories(repositoryNames=[name])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RepositoryNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"repository {name!r} is still described after its delete")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """UploadLayerPart takes a part of exactly 10 MiB and then one of 10 MiB plus a byte; the upload
    completes to one AVAILABLE layer whose size and sha256 are those of both parts in order.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_UploadLayerPart.html
    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/service-quotas.html
    """
    # Parts this large travel base64-encoded in the JSON body; allow the send time to finish.
    ecr = ctx.client("ecr", config=Config(read_timeout=300, connect_timeout=30))
    repo = ctx.unique_name("sim2real-ecr-tenmib-")
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _drop_repo(ecr, repo))

    rng = random.Random(repo)
    head = rng.randbytes(_TEN_MIB)
    tail = rng.randbytes(_TEN_MIB + 1)
    upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]

    first = ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload_id, partFirstByte=0, partLastByte=_TEN_MIB - 1,
        layerPartBlob=head,
    )
    got = (first["repositoryName"], first["uploadId"], first["lastByteReceived"])
    want = (repo, upload_id, _TEN_MIB - 1)
    assert got == want, f"the 10 MiB part answered {got!r}, expected {want!r}"

    end = 2 * _TEN_MIB
    second = ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload_id, partFirstByte=_TEN_MIB, partLastByte=end,
        layerPartBlob=tail,
    )
    assert second["lastByteReceived"] == end, (
        f"the {_TEN_MIB + 1}-byte part left lastByteReceived {second['lastByteReceived']!r}, "
        f"expected {end}"
    )

    digest = "sha256:" + hashlib.sha256(head + tail).hexdigest()
    done = ecr.complete_layer_upload(repositoryName=repo, uploadId=upload_id, layerDigests=[digest])
    assert done["layerDigest"] == digest, (
        f"CompleteLayerUpload named digest {done['layerDigest']!r}, expected {digest!r}"
    )

    seen = ecr.batch_check_layer_availability(repositoryName=repo, layerDigests=[digest])
    layers = [(x["layerDigest"], x["layerAvailability"], x["layerSize"]) for x in seen["layers"]]
    assert (layers, seen["failures"]) == ([(digest, "AVAILABLE", end + 1)], []), (
        f"BatchCheckLayerAvailability answered layers {layers!r} failures {seen['failures']!r}, "
        f"expected one AVAILABLE layer of {end + 1} bytes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
