"""layer-parts-of-20-and-5-mib-join-in-order-and-a-noncontiguous-part-is-rejected."""
from __future__ import annotations

import hashlib
import random
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-parts-of-20-and-5-mib-join-in-order-and-a-noncontiguous-part-is-rejected"
GROUP = "layer-upload"
SERVICES = ["ecr"]

_MIB = 1024 * 1024
_FIRST = 20 * _MIB
_SECOND = 5 * _MIB
# The refused part starts this many bytes past the end of what the upload already holds.
_SKIP = 4096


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


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(
        f"the part was accepted, answering lastByteReceived "
        f"{answer.get('lastByteReceived')!r}, but it does not continue the upload"
    )


@tags(
    "axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
    "dp:api", "plane:data",
)
def run(ctx) -> None:
    """A 20 MiB part then a 5 MiB part complete to one 25 MiB layer of their bytes in order; a part
    whose partFirstByte skips past the received bytes is refused InvalidLayerPartException
    naming the expected byte, and leaves the upload's offset where it was.
    """
    ecr = ctx.client("ecr", config=Config(read_timeout=300, connect_timeout=30))
    repo = ctx.unique_name("sim2real-ecr-twopart-")
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _remove_repository(ecr, repo))

    rng = random.Random(repo)
    head = rng.randbytes(_FIRST)
    tail = rng.randbytes(_SECOND)
    digest = "sha256:" + hashlib.sha256(head + tail).hexdigest()
    upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]

    first = ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload_id,
        partFirstByte=0, partLastByte=_FIRST - 1, layerPartBlob=head,
    )
    assert first["lastByteReceived"] == _FIRST - 1, (
        f"after the 20 MiB part lastByteReceived is {first['lastByteReceived']!r}, "
        f"expected {_FIRST - 1}"
    )

    skipped_to = _FIRST + _SKIP
    got = _refusal(lambda: ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload_id,
        partFirstByte=skipped_to, partLastByte=skipped_to + _SECOND - 1, layerPartBlob=tail,
    ))
    code, message = got
    message = message or ""
    assert code == "InvalidLayerPartException" and (
        message.startswith("First byte of the layer part is ")
        and message.endswith(f" instead of {_FIRST}")
    ), (
        f"the non-contiguous part was refused {got!r}, expected InvalidLayerPartException "
        f"'First byte of the layer part is <sent> instead of {_FIRST}'"
    )

    # The refusal kept nothing: the same bytes at the expected offset land exactly after part one.
    second = ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload_id,
        partFirstByte=_FIRST, partLastByte=_FIRST + _SECOND - 1, layerPartBlob=tail,
    )
    assert second["lastByteReceived"] == _FIRST + _SECOND - 1, (
        f"after the contiguous 5 MiB part lastByteReceived is {second['lastByteReceived']!r}, "
        f"expected {_FIRST + _SECOND - 1}"
    )

    done = ecr.complete_layer_upload(
        repositoryName=repo, uploadId=upload_id, layerDigests=[digest]
    )
    assert done["layerDigest"] == digest, (
        f"CompleteLayerUpload answered layerDigest {done['layerDigest']!r}, expected the sha256 "
        f"of both parts in order {digest!r}"
    )

    found = ecr.batch_check_layer_availability(repositoryName=repo, layerDigests=[digest])
    layers = [(x["layerDigest"], x["layerAvailability"], x["layerSize"]) for x in found["layers"]]
    assert (found["failures"], layers) == ([], [(digest, "AVAILABLE", _FIRST + _SECOND)]), (
        f"BatchCheckLayerAvailability reported failures {found['failures']!r} and layers "
        f"{layers!r}, expected one AVAILABLE layer of {_FIRST + _SECOND} bytes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
