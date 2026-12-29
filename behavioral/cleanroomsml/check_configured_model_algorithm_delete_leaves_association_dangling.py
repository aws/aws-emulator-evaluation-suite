"""configured-model-algorithm-delete-leaves-association-dangling."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configured-model-algorithm-delete-leaves-association-dangling"
GROUP = "dependency-guards"
SERVICES = ["cleanroomsml"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "cleanrooms-ml.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _refusal_once_deleted(read) -> tuple[str, str]:
    """The refusal ``read`` ends on, read until a delete it follows becomes visible."""
    for _ in range(10):
        try:
            result = read()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        time.sleep(1.5)
    raise AssertionError(f"the deleted resource still reads back: {result!r}")


def _push_blob(ecr, repo_name: str, blob: bytes) -> str:
    """Upload ``blob`` as one layer part and return its sha256 digest."""
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()
    upload_id = ecr.initiate_layer_upload(repositoryName=repo_name)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo_name, uploadId=upload_id,
        partFirstByte=0, partLastByte=len(blob) - 1, layerPartBlob=blob,
    )
    ecr.complete_layer_upload(repositoryName=repo_name, uploadId=upload_id, layerDigests=[digest])
    return digest


def _push_training_image(ecr, repo_name: str, tag: str) -> None:
    """Write a one-layer image of a shell entrypoint into the repository under ``tag``."""
    script = b"#!/bin/sh\necho training\n"
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        info = tarfile.TarInfo("opt/ml/code/train")
        info.size, info.mode = len(script), 0o755
        tar.addfile(info, io.BytesIO(script))
    layer_tar = raw.getvalue()
    layer = gzip.compress(layer_tar, mtime=0)
    config = json.dumps({
        "architecture": "amd64",
        "os": "linux",
        "config": {"Entrypoint": ["/opt/ml/code/train"]},
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(layer_tar).hexdigest()]},
    }).encode()
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {
            "mediaType": "application/vnd.docker.container.image.v1+json",
            "size": len(config),
            "digest": _push_blob(ecr, repo_name, config),
        },
        "layers": [{
            "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
            "size": len(layer),
            "digest": _push_blob(ecr, repo_name, layer),
        }],
    }
    ecr.put_image(
        repositoryName=repo_name,
        imageManifest=json.dumps(manifest),
        imageManifestMediaType=manifest["mediaType"],
        imageTag=tag,
    )


def _register_algorithm(crml, **kwargs) -> str:
    """Create the algorithm, retrying only while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(8):
        try:
            return crml.create_configured_model_algorithm(**kwargs)["configuredModelAlgorithmArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a configured model algorithm that a membership association uses succeeds: the
    algorithm reads not found while the association stays readable and listed, naming it.
    """
    iam = ctx.client("iam")
    ecr = ctx.client("ecr")
    cr = ctx.client("cleanrooms")
    crml = ctx.client("cleanroomsml")

    repo_name = ctx.unique_name("sim2real-crml-trainer-").lower()
    repo = ecr.create_repository(
        repositoryName=repo_name, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=repo_name, force=True),
        "RepositoryNotFoundException",
    ))

    _push_training_image(ecr, repo_name, "train")

    role_name = ctx.unique_name("sim2real-crml-algo-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    pull_policy = "image-pull"
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=pull_policy,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": [
                    "ecr:BatchGetImage",
                    "ecr:GetDownloadUrlForLayer",
                    "ecr:BatchCheckLayerAvailability",
                ],
                "Resource": repo["repositoryArn"],
            }],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=pull_policy), "NoSuchEntity"
    ))

    algorithm_arn = _register_algorithm(
        crml,
        name=ctx.unique_name("sim2real-crml-algo-"),
        roleArn=role_arn,
        trainingContainerConfig={"imageUri": f"{repo['repositoryUri']}:train"},
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: crml.delete_configured_model_algorithm(configuredModelAlgorithmArn=algorithm_arn),
        "ResourceNotFoundException",
    ))

    collaboration_id = cr.create_collaboration(
        name=ctx.unique_name("sim2real-crml-dep-collab-"),
        description="sim2real dependency guard",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="owner",
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: cr.delete_collaboration(collaborationIdentifier=collaboration_id),
        "ResourceNotFoundException",
    ))
    # The creator's membership goes with the collaboration's delete.
    membership_id = cr.create_membership(
        collaborationIdentifier=collaboration_id,
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["membership"]["id"]

    association_arn = crml.create_configured_model_algorithm_association(
        membershipIdentifier=membership_id,
        configuredModelAlgorithmArn=algorithm_arn,
        name=ctx.unique_name("sim2real-crml-dep-assoc-"),
        tags={"sim2real": CHECK},
    )["configuredModelAlgorithmAssociationArn"]
    ctx.on_cleanup(_teardown(
        lambda: crml.delete_configured_model_algorithm_association(
            membershipIdentifier=membership_id,
            configuredModelAlgorithmAssociationArn=association_arn,
        ),
        "ResourceNotFoundException",
    ))

    linked = crml.get_configured_model_algorithm_association(
        membershipIdentifier=membership_id,
        configuredModelAlgorithmAssociationArn=association_arn,
    )
    assert linked["configuredModelAlgorithmArn"] == algorithm_arn, (
        f"the new association names {linked['configuredModelAlgorithmArn']!r}, not its algorithm"
    )

    crml.delete_configured_model_algorithm(configuredModelAlgorithmArn=algorithm_arn)

    missing = ("ResourceNotFoundException", f"Configured Model Algorithm: {algorithm_arn} not found.")
    read = _refusal_once_deleted(
        lambda: crml.get_configured_model_algorithm(configuredModelAlgorithmArn=algorithm_arn)
    )
    assert read == missing, f"reading the deleted algorithm answered {read!r}, expected {missing!r}"
    redelete = _refusal(
        lambda: crml.delete_configured_model_algorithm(configuredModelAlgorithmArn=algorithm_arn)
    )
    assert redelete == missing, (
        f"deleting the algorithm again answered {redelete!r}, expected {missing!r}"
    )

    survivor = crml.get_configured_model_algorithm_association(
        membershipIdentifier=membership_id,
        configuredModelAlgorithmAssociationArn=association_arn,
    )
    kept = ("name", "configuredModelAlgorithmArn", "createTime", "updateTime")
    changed = {k: (linked[k], survivor[k]) for k in kept if linked[k] != survivor[k]}
    assert not changed, f"the algorithm's delete changed the association: {changed!r}"
    listed = crml.list_configured_model_algorithm_associations(membershipIdentifier=membership_id)[
        "configuredModelAlgorithmAssociations"]
    rows = [a for a in listed if a["configuredModelAlgorithmAssociationArn"] == association_arn]
    assert [r["configuredModelAlgorithmArn"] for r in rows] == [algorithm_arn], (
        f"the membership's associations list holds {rows!r} for the association"
    )

    crml.delete_configured_model_algorithm_association(
        membershipIdentifier=membership_id,
        configuredModelAlgorithmAssociationArn=association_arn,
    )
    unlinked = _refusal_once_deleted(
        lambda: crml.get_configured_model_algorithm_association(
            membershipIdentifier=membership_id,
            configuredModelAlgorithmAssociationArn=association_arn,
        )
    )
    unlinked_expected = (
        "ResourceNotFoundException",
        f"Configured Model Algorithm Association: {association_arn} not found.",
    )
    assert unlinked == unlinked_expected, (
        f"reading the deleted association answered {unlinked!r}, expected {unlinked_expected!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
