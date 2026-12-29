"""upload-id-issued-by-one-repository-rejected-by-another."""
from __future__ import annotations

import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-id-issued-by-one-repository-rejected-by-another"
GROUP = "layer-upload"
SERVICES = ["ecr"]

_UUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"


def _drop_unless_missing(undo, *not_found: str):
    """Teardown that re-raises every failure but the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _refused(fn):
    """The (code, message) ``fn`` is refused with; raises when it is accepted instead."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call was accepted: {accepted!r}")


def _own_repository(ctx, ecr, prefix: str) -> str:
    name = ctx.unique_name(prefix).lower()
    resp = ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_drop_unless_missing(lambda n=name: ecr.delete_repository(repositoryName=n, force=True),
                                        "RepositoryNotFoundException"))
    assert resp["repository"]["repositoryName"] == name, f"created {resp['repository']!r}"
    return name


def _availability(ecr, repo: str, digest: str):
    """AVAILABLE/UNAVAILABLE for ``digest`` in ``repo``, or the failure code reported for it."""
    resp = ecr.batch_check_layer_availability(repositoryName=repo, layerDigests=[digest])
    if resp["layers"]:
        return resp["layers"][0]["layerAvailability"]
    return resp["failures"][0]["failureCode"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An uploadId belongs to the repository that issued it: UploadLayerPart and CompleteLayerUpload
    naming it under another repository fail UploadNotFoundException, and the issuing upload is intact.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_UploadLayerPart.html
    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_CompleteLayerUpload.html
    """
    ecr = ctx.client("ecr")
    issuer = _own_repository(ctx, ecr, "sim2real-ecr-upown-")
    stranger = _own_repository(ctx, ecr, "sim2real-ecr-upoth-")

    blob = bytes(range(256)) * 8
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()

    upload_id = ecr.initiate_layer_upload(repositoryName=issuer)["uploadId"]
    assert re.fullmatch(_UUID, upload_id), f"InitiateLayerUpload returned uploadId {upload_id!r}"

    elsewhere = _refused(lambda: ecr.upload_layer_part(
        repositoryName=stranger, uploadId=upload_id, partFirstByte=0,
        partLastByte=len(blob) - 1, layerPartBlob=blob,
    ))
    assert elsewhere == (
        "UploadNotFoundException",
        f"The upload with id '{upload_id}' in the repository with name '{stranger}' "
        f"in registry with id '{ctx.account}' does not exist",
    ), f"a part sent to another repository under this uploadId gave {elsewhere!r}"

    # The issuing session must still be at byte 0: a part starting there is contiguous only if
    # the refused part never reached it.
    part = ecr.upload_layer_part(repositoryName=issuer, uploadId=upload_id, partFirstByte=0,
                                 partLastByte=len(blob) - 1, layerPartBlob=blob)
    assert part["lastByteReceived"] == len(blob) - 1, (
        f"the issuing repository received up to byte {part['lastByteReceived']!r}, expected {len(blob) - 1}"
    )

    finish_elsewhere = _refused(lambda: ecr.complete_layer_upload(
        repositoryName=stranger, uploadId=upload_id, layerDigests=[digest],
    ))
    assert finish_elsewhere == (
        "UploadNotFoundException",
        f"The upload with id '{upload_id}' in the repository with name '{stranger}' "
        f"in registry with id '{ctx.account}' does not exist",
    ), f"completing the upload under another repository gave {finish_elsewhere!r}"
    stranger_view = _availability(ecr, stranger, digest)
    assert stranger_view == "UNAVAILABLE", (
        f"the refused completion left the layer {stranger_view!r} in the other repository"
    )

    done = ecr.complete_layer_upload(repositoryName=issuer, uploadId=upload_id, layerDigests=[digest])
    assert (done["uploadId"], done["layerDigest"]) == (upload_id, digest), (
        f"completing in the issuing repository returned {done!r}"
    )
    issuer_view = _availability(ecr, issuer, digest)
    assert issuer_view == "AVAILABLE", f"the completed layer reads {issuer_view!r} where it was uploaded"
    stranger_after = _availability(ecr, stranger, digest)
    assert stranger_after == "UNAVAILABLE", (
        f"a layer completed in one repository reads {stranger_after!r} in another"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
