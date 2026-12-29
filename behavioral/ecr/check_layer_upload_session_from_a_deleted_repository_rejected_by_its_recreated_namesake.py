"""layer-upload-session-from-a-deleted-repository-rejected-by-its-recreated-namesake."""
from __future__ import annotations

import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-upload-session-from-a-deleted-repository-rejected-by-its-recreated-namesake"
GROUP = "layer-upload"
SERVICES = ["ecr"]

_UPLOAD_ID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"


def _delete_tolerating(undo, *not_found: str):
    """Teardown raising on any failure other than the listed not-found codes."""

    def execute() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return execute


def _refusal_of(fn):
    """The ClientError (code, message) of ``fn``; an accepted call fails the check."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused, it returned {value!r}")


def _create(ctx, ecr, name: str) -> None:
    resp = ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_delete_tolerating(lambda n=name: ecr.delete_repository(repositoryName=n, force=True),
                                      "RepositoryNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:ecr:{re.escape(ctx.region)}:{ctx.account}:repository/{re.escape(name)}",
        resp["repository"]["repositoryArn"],
    ), f"repository ARN has an unexpected form: {resp['repository']['repositoryArn']!r}"


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A layer upload begun in a repository dies with it: after the repository is deleted and
    recreated under the same name, the old uploadId fails UploadNotFoundException, a new one works.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_UploadLayerPart.html
    """
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-ecr-uprecr-").lower()
    blob = b"first half of a layer;" * 32 + b"second half of a layer;" * 32
    half = len(blob) // 2
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()

    _create(ctx, ecr, name)
    old_id = ecr.initiate_layer_upload(repositoryName=name)["uploadId"]
    assert re.fullmatch(_UPLOAD_ID, old_id), f"InitiateLayerUpload returned uploadId {old_id!r}"
    first = ecr.upload_layer_part(repositoryName=name, uploadId=old_id, partFirstByte=0,
                                  partLastByte=half - 1, layerPartBlob=blob[:half])
    assert first["lastByteReceived"] == half - 1, (
        f"the first part reached byte {first['lastByteReceived']!r}, expected {half - 1}"
    )

    ecr.delete_repository(repositoryName=name, force=True)
    missing = _refusal_of(lambda: ecr.describe_repositories(repositoryNames=[name]))
    assert missing == (
        "RepositoryNotFoundException",
        f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'",
    ), f"the deleted repository still reads as {missing!r}"
    _create(ctx, ecr, name)

    resumed = _refusal_of(lambda: ecr.upload_layer_part(
        repositoryName=name, uploadId=old_id, partFirstByte=half,
        partLastByte=len(blob) - 1, layerPartBlob=blob[half:],
    ))
    assert resumed == (
        "UploadNotFoundException",
        f"The upload with id '{old_id}' in the repository with name '{name}' "
        f"in registry with id '{ctx.account}' does not exist",
    ), f"resuming the old upload in the recreated repository gave {resumed!r}"
    finished = _refusal_of(lambda: ecr.complete_layer_upload(
        repositoryName=name, uploadId=old_id, layerDigests=[digest],
    ))
    assert finished == resumed, f"completing the old upload gave {finished!r}, expected {resumed!r}"
    check = ecr.batch_check_layer_availability(repositoryName=name, layerDigests=[digest])
    seen = ([(la["layerDigest"], la["layerAvailability"]) for la in check["layers"]], check["failures"])
    assert seen == ([(digest, "UNAVAILABLE")], []), (
        f"the recreated repository reports the old upload's layer as {seen!r}"
    )

    new_id = ecr.initiate_layer_upload(repositoryName=name)["uploadId"]
    assert re.fullmatch(_UPLOAD_ID, new_id) and new_id != old_id, (
        f"the recreated repository issued uploadId {new_id!r}"
    )
    ecr.upload_layer_part(repositoryName=name, uploadId=new_id, partFirstByte=0,
                          partLastByte=len(blob) - 1, layerPartBlob=blob)
    done = ecr.complete_layer_upload(repositoryName=name, uploadId=new_id, layerDigests=[digest])
    assert done["layerDigest"] == digest, f"the fresh upload committed {done['layerDigest']!r}"
    after = ecr.batch_check_layer_availability(repositoryName=name, layerDigests=[digest])
    assert [(la["layerDigest"], la["layerAvailability"], la["layerSize"]) for la in after["layers"]] == [
        (digest, "AVAILABLE", len(blob))
    ], f"the freshly uploaded layer reads {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
