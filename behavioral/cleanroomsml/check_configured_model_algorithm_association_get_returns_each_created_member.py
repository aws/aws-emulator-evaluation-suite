"""configured-model-algorithm-association-get-returns-each-created-member."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configured-model-algorithm-association-get-returns-each-created-member"
GROUP = "representation"
SERVICES = ["cleanroomsml"]

_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _blob(ecr, repo: str, data: bytes) -> str:
    """Upload ``data`` as one content-addressed blob of ``repo``; returns its digest."""
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload, partFirstByte=0,
        partLastByte=len(data) - 1, layerPartBlob=data,
    )
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return digest


def _push_training_image(ecr, repo: str, tag: str) -> None:
    """Push a one-layer image holding only a script this check writes."""
    script = b"print('training entry point')\n"
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tar:
        info = tarfile.TarInfo("train.py")
        info.size, info.mtime = len(script), 0
        tar.addfile(info, io.BytesIO(script))
    layer_tar = tar_buf.getvalue()
    layer = gzip.compress(layer_tar, mtime=0)
    config = json.dumps({
        "architecture": "amd64",
        "os": "linux",
        "config": {"Entrypoint": ["python3", "/train.py"]},
        "rootfs": {"type": "layers",
                   "diff_ids": ["sha256:" + hashlib.sha256(layer_tar).hexdigest()]},
    }).encode()
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": len(config), "digest": _blob(ecr, repo, config)},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": len(layer), "digest": _blob(ecr, repo, layer)}],
    }
    ecr.put_image(
        repositoryName=repo, imageManifest=json.dumps(manifest), imageTag=tag,
        imageManifestMediaType=manifest["mediaType"],
    )


def _create_with_role_retry(ctx, crml, **kwargs) -> str:
    # A new role is refused until IAM has propagated it to the service.
    attempts, delay = 0, 2.0
    deadline = time.monotonic() + _cap(ctx, 120.0)
    while True:
        attempts += 1
        try:
            return crml.create_configured_model_algorithm(**kwargs)["configuredModelAlgorithmArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            if attempts >= 10 or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetConfiguredModelAlgorithmAssociation returns every member the create set, the nested
    privacy policies included, and ListTagsForResource returns the tags given at create.
    """
    iam = ctx.client("iam")
    ecr = ctx.client("ecr")
    cr = ctx.client("cleanrooms")
    crml = ctx.client("cleanroomsml")

    repo_name = ctx.unique_name("sim2real-behav-crml-assoc-").lower()
    repo = ecr.create_repository(
        repositoryName=repo_name, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]
    ctx.on_cleanup(_teardown(
        lambda n=repo_name: ecr.delete_repository(repositoryName=n, force=True),
        "RepositoryNotFoundException",
    ))
    _push_training_image(ecr, repo_name, "v1")

    role_name = ctx.unique_name("sim2real-behav-crml-assoc-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cleanrooms-ml.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    pull = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
                "Resource": repo["repositoryArn"],
            },
            {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="image-pull", PolicyDocument=json.dumps(pull))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="image-pull"),
        "NoSuchEntity",
    ))

    algo_arn = _create_with_role_retry(
        ctx,
        crml,
        name=ctx.unique_name("sim2real-behav-crml-assoc-"),
        roleArn=role_arn,
        trainingContainerConfig={"imageUri": f"{repo['repositoryUri']}:v1"},
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda a=algo_arn: crml.delete_configured_model_algorithm(configuredModelAlgorithmArn=a),
        "ResourceNotFoundException",
    ))
    algo_shape = (f"arn:aws[-a-z]*:cleanrooms-ml:{re.escape(ctx.region)}:{ctx.account}"
                  r":configured-model-algorithm/[-a-zA-Z0-9_/.]+")
    assert re.fullmatch(algo_shape, algo_arn), (
        f"CreateConfiguredModelAlgorithm answered ARN {algo_arn!r}"
    )

    collab_id = cr.create_collaboration(
        name=ctx.unique_name("sim2real-behav-crml-assoc-"),
        description="single-member collaboration",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="owner",
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]["id"]
    ctx.on_cleanup(_teardown(
        lambda c=collab_id: cr.delete_collaboration(collaborationIdentifier=c),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(_UUID, collab_id), f"CreateCollaboration answered id {collab_id!r}"
    # The creator's membership goes with the collaboration's delete.
    membership_id = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK},
    )["membership"]["id"]
    assert re.fullmatch(_UUID, membership_id), f"CreateMembership answered id {membership_id!r}"

    privacy = {
        "policies": {
            "trainedModels": {
                "containerLogs": [{
                    "allowedAccountIds": [ctx.account],
                    "logType": "ERROR_SUMMARY",
                    "logRedactionConfiguration": {"entitiesToRedact": ["NUMBERS"]},
                }],
                "containerMetrics": {"noiseLevel": "MEDIUM"},
                "maxArtifactSize": {"unit": "GB", "value": 2.5},
            },
            "trainedModelExports": {
                "filesToExport": ["MODEL"],
                "maxSize": {"unit": "GB", "value": 1.25},
            },
            "trainedModelInferenceJobs": {
                "containerLogs": [{
                    "allowedAccountIds": [ctx.account], "logType": "ALL", "filterPattern": "ERROR",
                }],
                "maxOutputSize": {"unit": "GB", "value": 3.0},
            },
        }
    }
    assoc_name = ctx.unique_name("sim2real-behav-crml-assoc-")
    description = "association carrying all three privacy policies"
    assoc_tags = {"sim2real": CHECK, "stage": "review"}
    assoc_arn = crml.create_configured_model_algorithm_association(
        membershipIdentifier=membership_id,
        configuredModelAlgorithmArn=algo_arn,
        name=assoc_name,
        description=description,
        privacyConfiguration=privacy,
        tags=assoc_tags,
    )["configuredModelAlgorithmAssociationArn"]
    ctx.on_cleanup(_teardown(
        lambda a=assoc_arn: crml.delete_configured_model_algorithm_association(
            membershipIdentifier=membership_id, configuredModelAlgorithmAssociationArn=a,
        ),
        "ResourceNotFoundException",
    ))
    assoc_shape = (f"arn:aws[-a-z]*:cleanrooms-ml:{re.escape(ctx.region)}:{ctx.account}"
                   f":membership/{membership_id}/configured-model-algorithm-association/"
                   r"[-a-zA-Z0-9_.]+")
    assert re.fullmatch(assoc_shape, assoc_arn), (
        f"association ARN {assoc_arn!r} is not an association ARN under membership "
        f"{membership_id!r}"
    )

    got = crml.get_configured_model_algorithm_association(
        membershipIdentifier=membership_id, configuredModelAlgorithmAssociationArn=assoc_arn,
    )
    sent = {
        "configuredModelAlgorithmAssociationArn": assoc_arn,
        "configuredModelAlgorithmArn": algo_arn,
        "membershipIdentifier": membership_id,
        "collaborationIdentifier": collab_id,
        "name": assoc_name,
        "description": description,
        "privacyConfiguration": privacy,
    }
    for member, want in sent.items():
        assert got.get(member) == want, (
            f"GetConfiguredModelAlgorithmAssociation {member} is {got.get(member)!r}, "
            f"expected {want!r}"
        )

    tag_deadline = time.monotonic() + _cap(ctx, 60.0)
    while (listed := crml.list_tags_for_resource(resourceArn=assoc_arn)["tags"]) != assoc_tags:
        assert time.monotonic() < tag_deadline, (
            f"ListTagsForResource on the association answered {listed!r}, expected {assoc_tags!r}"
        )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
