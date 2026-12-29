"""trained-model-incremental-base-arn-over-length-rejected."""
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

CHECK = "trained-model-incremental-base-arn-over-length-rejected"
GROUP = "validation"
SERVICES = ["cleanroomsml"]

_ARN_MAX = 2048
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _base_model_arn(prefix: str, length: int) -> str:
    """A pattern-valid trained model ARN padded to exactly ``length`` characters."""
    return prefix + "m" * (length - len(prefix))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateTrainedModel refuses an incremental base trainedModelArn over its 2048 maximum with
    a ValidationException naming the member, and a 2048-character one as a malformed, too-long ARN.
    """
    cr = ctx.client("cleanrooms")
    crml = ctx.client("cleanroomsml")
    iam = ctx.client("iam")
    ecr = ctx.client("ecr")
    repo_name = ctx.unique_name("sim2real-behav-crml-tm-").lower()
    repo = ecr.create_repository(
        repositoryName=repo_name, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]
    ctx.on_cleanup(_teardown(
        lambda n=repo_name: ecr.delete_repository(repositoryName=n, force=True),
        "RepositoryNotFoundException",
    ))
    _push_training_image(ecr, repo_name, "v1")

    role_name = ctx.unique_name("sim2real-behav-crml-tm-")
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
        name=ctx.unique_name("sim2real-behav-crml-tm-"),
        roleArn=role_arn,
        trainingContainerConfig={"imageUri": f"{repo['repositoryUri']}:v1"},
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda a=algo_arn: crml.delete_configured_model_algorithm(configuredModelAlgorithmArn=a),
        "ResourceNotFoundException",
    ))

    collab_id = cr.create_collaboration(
        name=ctx.unique_name("sim2real-behav-crml-tm-"),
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
    # The creator's membership goes with the collaboration's delete. The input channel named
    # below does not exist and each base ARN is refused as invalid, so no request starts training.
    membership_id = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK},
    )["membership"]["id"]
    assert re.fullmatch(_UUID, membership_id), f"CreateMembership answered id {membership_id!r}"
    assoc_arn = crml.create_configured_model_algorithm_association(
        membershipIdentifier=membership_id,
        configuredModelAlgorithmArn=algo_arn,
        name=ctx.unique_name("sim2real-behav-crml-tm-"),
        tags={"sim2real": CHECK},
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
        f"CreateConfiguredModelAlgorithmAssociation answered ARN {assoc_arn!r}"
    )
    scope = f"arn:aws:cleanrooms-ml:{ctx.region}:{ctx.account}:membership/{membership_id}"
    model_prefix = f"{scope}/trained-model/"
    request = {
        "membershipIdentifier": membership_id,
        "name": ctx.unique_name("sim2real-behav-crml-tm-"),
        "configuredModelAlgorithmAssociationArn": assoc_arn,
        "resourceConfig": {"instanceType": "ml.m5.large", "instanceCount": 1, "volumeSizeInGB": 10},
        "dataChannels": [{"mlInputChannelArn": f"{scope}/ml-input-channel/absent",
                          "channelName": "train"}],
    }

    at_max = _base_model_arn(model_prefix, _ARN_MAX)
    over = _base_model_arn(model_prefix, _ARN_MAX + 1)
    assert (len(at_max), len(over)) == (_ARN_MAX, _ARN_MAX + 1), (
        f"built ARNs of {len(at_max)} and {len(over)} characters"
    )

    refused = _refusal(lambda: crml.create_trained_model(
        **request,
        incrementalTrainingDataChannels=[{"trainedModelArn": over, "channelName": "base"}],
    ))
    want = (
        "ValidationException",
        "1 validation error detected: Value at "
        "'incrementalTrainingDataChannels.1.member.trainedModelArn' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_ARN_MAX}",
    )
    assert refused == want, (
        f"the {_ARN_MAX + 1}-character base ARN answered {refused!r}, expected {want!r}"
    )

    control = _refusal(lambda: crml.create_trained_model(
        **request,
        incrementalTrainingDataChannels=[{"trainedModelArn": at_max, "channelName": "base"}],
    ))
    want_control = ("ValidationException", "Malformed ARN - ARN is too long")
    assert control == want_control, (
        f"the {_ARN_MAX}-character base ARN answered {control!r}, expected {want_control!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
