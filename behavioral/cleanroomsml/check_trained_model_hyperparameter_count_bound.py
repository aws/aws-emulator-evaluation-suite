"""trained-model-hyperparameter-count-bound."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trained-model-hyperparameter-count-bound"
GROUP = "request-validation"
SERVICES = ["cleanroomsml"]

_MANIFEST_TYPE = "application/vnd.docker.distribution.manifest.v2+json"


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
    raise AssertionError(f"expected the request to be refused, but it was accepted: {result!r}")


def _upload_blob(ecr, repo: str, blob: bytes) -> str:
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()
    upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload_id,
        partFirstByte=0, partLastByte=len(blob) - 1, layerPartBlob=blob,
    )
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload_id, layerDigests=[digest])
    return digest


def _push_image(ecr, repo: str, tag: str) -> None:
    """Push a one-layer image holding a single text file the check writes."""
    content = b"training container placeholder\n"
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tar:
        info = tarfile.TarInfo("opt/ml/README")
        info.size = len(content)
        info.mtime = 0
        tar.addfile(info, io.BytesIO(content))
    tar_bytes = tar_buf.getvalue()
    layer = gzip.compress(tar_bytes, mtime=0)
    config = json.dumps({
        "architecture": "amd64",
        "os": "linux",
        "config": {},
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(tar_bytes).hexdigest()]},
    }).encode()
    layer_digest = _upload_blob(ecr, repo, layer)
    config_digest = _upload_blob(ecr, repo, config)
    manifest = {
        "schemaVersion": 2,
        "mediaType": _MANIFEST_TYPE,
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": len(config), "digest": config_digest},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": len(layer), "digest": layer_digest}],
    }
    ecr.put_image(repositoryName=repo, imageManifest=json.dumps(manifest),
                  imageManifestMediaType=_MANIFEST_TYPE, imageTag=tag)


def _create_algorithm(crml, **kwargs) -> str:
    """CreateConfiguredModelAlgorithm, retried while the new role is still propagating in IAM."""
    last = None
    for attempt in range(8):
        try:
            return crml.create_configured_model_algorithm(**kwargs)["configuredModelAlgorithmArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            last = exc
            time.sleep(min(4 * 2 ** attempt, 20))
    raise AssertionError(f"the configured model algorithm was never created: {last}")


def _cancel_listed_models(crml, membership_id: str) -> None:
    """Cancel every trained model the membership lists; a refused create leaves none to cancel."""
    for page in crml.get_paginator("list_trained_models").paginate(membershipIdentifier=membership_id):
        for model in page["trainedModels"]:
            crml.cancel_trained_model(
                membershipIdentifier=membership_id, trainedModelArn=model["trainedModelArn"]
            )


def _hyperparameters(count: int) -> dict:
    return {f"learning_param_{n:03d}": str(n) for n in range(count)}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With an association the membership holds, a trained model request with 101 hyperparameters is
    refused as a validation error naming the member, while exactly 100 pass validation and a zero
    volume size is the only error reported; no trained model is created by either."""
    ecr = ctx.client("ecr")
    iam = ctx.client("iam")
    cr = ctx.client("cleanrooms")
    crml = ctx.client("cleanroomsml")

    repo = ctx.unique_name("sim2real-behav-crml-tmhp-")
    repo_info = ecr.create_repository(
        repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=repo, force=True), "RepositoryNotFoundException"
    ))
    _push_image(ecr, repo, "v1")

    role_name = ctx.unique_name("sim2real-behav-crml-tmhp-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "cleanrooms-ml.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="image-read",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
                                           "ecr:BatchCheckLayerAvailability"],
             "Resource": repo_info["repositoryArn"]},
            {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="image-read"), "NoSuchEntity"
    ))

    algo_arn = _create_algorithm(
        crml, name=ctx.unique_name("sim2real-behav-crml-tmhp-"), roleArn=role_arn,
        trainingContainerConfig={"imageUri": f"{repo_info['repositoryUri']}:v1"},
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: crml.delete_configured_model_algorithm(configuredModelAlgorithmArn=algo_arn),
        "ResourceNotFoundException",
    ))

    collab_id = cr.create_collaboration(
        name=ctx.unique_name("sim2real-behav-crml-tmhp-"), description="hyperparameter bound",
        members=[], creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="creator", queryLogStatus="DISABLED", tags={"sim2real": CHECK},
    )["collaboration"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: cr.delete_collaboration(collaborationIdentifier=collab_id), "ResourceNotFoundException"
    ))
    membership_id = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK},
    )["membership"]["id"]

    assoc_arn = crml.create_configured_model_algorithm_association(
        membershipIdentifier=membership_id, configuredModelAlgorithmArn=algo_arn,
        name=ctx.unique_name("sim2real-behav-crml-tmhp-"), tags={"sim2real": CHECK},
    )["configuredModelAlgorithmAssociationArn"]
    ctx.on_cleanup(_teardown(
        lambda: crml.delete_configured_model_algorithm_association(
            membershipIdentifier=membership_id, configuredModelAlgorithmAssociationArn=assoc_arn),
        "ResourceNotFoundException",
    ))

    channel_arn = (f"arn:aws:cleanrooms-ml:{ctx.region}:{ctx.account}:membership/"
                   f"{membership_id}/ml-input-channel/00000000-0000-0000-0000-000000000000")
    model_name = ctx.unique_name("sim2real-behav-crml-tmhp-")
    # The SDK would refuse a zero volume size before sending it; the service is what is graded.
    unchecked = ctx.client("cleanroomsml", config=Config(parameter_validation=False))

    ctx.on_cleanup(lambda: _cancel_listed_models(crml, membership_id))

    def create_model(count: int, volume_gb: int):
        return lambda: unchecked.create_trained_model(
            membershipIdentifier=membership_id, name=model_name,
            configuredModelAlgorithmAssociationArn=assoc_arn,
            hyperparameters=_hyperparameters(count),
            resourceConfig={"instanceType": "ml.m5.large", "volumeSizeInGB": volume_gb},
            dataChannels=[{"mlInputChannelArn": channel_arn, "channelName": "train"}],
        )

    code, message = _refusal(create_model(101, 1))
    assert code == "ValidationException", f"101 hyperparameters were refused with {code!r}: {message!r}"
    expected = ("1 validation error detected: Value at 'hyperparameters' failed to satisfy "
                "constraint: Member must have length less than or equal to 100")
    assert message == expected, f"101 hyperparameters gave message {message!r}, expected {expected!r}"

    code, message = _refusal(create_model(100, 0))
    assert code == "ValidationException", (
        f"100 hyperparameters beside a zero volume size were refused with {code!r}: {message!r}"
    )
    expected = ("1 validation error detected: Value at 'resourceConfig.volumeSizeInGB' failed to "
                "satisfy constraint: Member must have value greater than or equal to 1")
    assert message == expected, (
        f"100 hyperparameters beside a zero volume size gave {message!r}, expected only the volume "
        f"error {expected!r}"
    )

    models = [m for page in crml.get_paginator("list_trained_models").paginate(
        membershipIdentifier=membership_id) for m in page["trainedModels"]]
    assert models == [], f"the membership lists trained models after both refusals: {models!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
