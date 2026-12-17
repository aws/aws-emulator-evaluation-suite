"""layer-part-whose-range-claims-one-byte-more-than-its-blob-is-refused."""
from __future__ import annotations

import hashlib
import random
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-part-whose-range-claims-one-byte-more-than-its-blob-is-refused"
GROUP = "layer-upload"
SERVICES = ["ecr"]

_PART = 10 * 1024 * 1024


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


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"a part whose range overstates its blob was accepted: {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UploadLayerPart refuses a 10 MiB blob whose partLastByte claims one byte more and stores none
    of it: the same upload then takes the blob with its true range from byte 0 and completes.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_UploadLayerPart.html
    """
    # A 10 MiB part travels base64-encoded in the JSON body; allow the send time to finish.
    ecr = ctx.client("ecr", config=Config(read_timeout=300, connect_timeout=30))
    repo = ctx.unique_name("sim2real-ecr-partrange-")
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _drop_repo(ecr, repo))

    blob = random.Random(repo).randbytes(_PART)
    upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]

    got = _refusal(lambda: ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload_id, partFirstByte=0, partLastByte=_PART,
        layerPartBlob=blob,
    ))
    want = (
        "InvalidLayerPartException",
        f"Provided layer part size {_PART + 1} does not match the blob size {_PART}",
    )
    assert got == want, (
        f"a range of {_PART + 1} bytes over a {_PART}-byte blob was refused {got!r}, "
        f"expected {want!r}"
    )

    # The legal neighbour: the same blob with its true range, from byte 0.
    part = ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload_id, partFirstByte=0, partLastByte=_PART - 1,
        layerPartBlob=blob,
    )
    assert part["lastByteReceived"] == _PART - 1, (
        f"the true-range part left lastByteReceived {part['lastByteReceived']!r}, "
        f"expected {_PART - 1}"
    )

    digest = "sha256:" + hashlib.sha256(blob).hexdigest()
    done = ecr.complete_layer_upload(repositoryName=repo, uploadId=upload_id, layerDigests=[digest])
    assert done["layerDigest"] == digest, (
        f"CompleteLayerUpload named digest {done['layerDigest']!r}, expected {digest!r}"
    )

    seen = ecr.batch_check_layer_availability(repositoryName=repo, layerDigests=[digest])
    layers = [(x["layerDigest"], x["layerAvailability"], x["layerSize"]) for x in seen["layers"]]
    assert (layers, seen["failures"]) == ([(digest, "AVAILABLE", _PART)], []), (
        f"BatchCheckLayerAvailability answered layers {layers!r} failures {seen['failures']!r}, "
        f"expected one AVAILABLE layer of {_PART} bytes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
