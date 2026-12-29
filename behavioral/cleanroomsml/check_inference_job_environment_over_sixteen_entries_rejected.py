"""inference-job-environment-over-sixteen-entries-rejected."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import tarfile
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inference-job-environment-over-sixteen-entries-rejected"
GROUP = "request-validation"
SERVICES = ["cleanroomsml"]


_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _shaped(value: str, pattern: str, what: str) -> str:
    """``value`` when it has its documented form; otherwise the check fails."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} does not have its documented form: {len(str(value))} characters"
    )
    return value


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(ctx, fn, undo) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success is undone, then raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(undo(result))
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _upload_blob(ecr, repo: str, blob: bytes) -> str:
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()
    upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload_id, partFirstByte=0,
        partLastByte=len(blob) - 1, layerPartBlob=blob,
    )
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload_id, layerDigests=[digest])
    return digest


def _push_image(ecr, repo: str, tag: str) -> None:
    """Push a one-layer image holding a single file this check writes; nothing is pulled."""
    content = b"training entry point placeholder\n"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        info = tarfile.TarInfo("algorithm.txt")
        info.size, info.mtime, info.mode = len(content), 0, 0o644
        tar.addfile(info, io.BytesIO(content))
    layer_tar = buf.getvalue()
    layer = gzip.compress(layer_tar, mtime=0)
    config = json.dumps({
        "architecture": "amd64", "os": "linux", "config": {},
        "rootfs": {"type": "layers",
                   "diff_ids": ["sha256:" + hashlib.sha256(layer_tar).hexdigest()]},
    }, separators=(",", ":")).encode()
    layer_digest = _upload_blob(ecr, repo, layer)
    config_digest = _upload_blob(ecr, repo, config)
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": len(config), "digest": config_digest},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": len(layer), "digest": layer_digest}],
    }
    ecr.put_image(
        repositoryName=repo, imageManifest=json.dumps(manifest), imageTag=tag,
        imageManifestMediaType="application/vnd.docker.distribution.manifest.v2+json",
    )


def _algorithm_source(ctx, iam, ecr) -> tuple[str, str]:
    """(role ARN, image URI) for algorithms whose image lives in a repository of this check."""
    repo = ctx.unique_name("sim2real-crml-img-").lower()
    repo_uri = ecr.create_repository(
        repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]["repositoryUri"]
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=repo, force=True),
        "RepositoryNotFoundException",
    ))
    _shaped(repo_uri, rf"{ctx.account}\.dkr\.ecr\.{re.escape(ctx.region)}\.[a-z0-9.-]+(:[0-9]+)?/"
            rf"{re.escape(repo)}", "the repository URI")
    _push_image(ecr, repo, "v1")
    role = ctx.unique_name("sim2real-crml-algo-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "cleanrooms-ml.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    _shaped(role_arn, rf"arn:aws[-a-z]*:iam::{ctx.account}:role/{re.escape(role)}", "the role ARN")
    pull = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
                   "ecr:BatchCheckLayerAvailability"],
        "Resource": f"arn:aws:ecr:{ctx.region}:{ctx.account}:repository/{repo}"}]}
    iam.put_role_policy(RoleName=role, PolicyName="image-pull", PolicyDocument=json.dumps(pull))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="image-pull"), "NoSuchEntity"
    ))
    return role_arn, f"{repo_uri}:v1"


def _algorithm_arn(ctx) -> str:
    return (rf"arn:aws[-a-z]*:cleanrooms-ml:{re.escape(ctx.region)}:{ctx.account}:"
            r"configured-model-algorithm/[-a-zA-Z0-9_/.]+")


def _association_arn(ctx, membership_id: str) -> str:
    return (rf"arn:aws[-a-z]*:cleanrooms-ml:{re.escape(ctx.region)}:{ctx.account}:membership/"
            rf"{membership_id}/configured-model-algorithm-association/[-a-zA-Z0-9_/.]+")


def _algorithm(ctx, crml, role_arn: str, image_uri: str) -> str:
    """A configured model algorithm; a collaboration takes each algorithm in one association."""
    # A new role becomes assumable by the service only after IAM propagates it.
    for attempt in range(10):
        try:
            arn = crml.create_configured_model_algorithm(
                name=ctx.unique_name("sim2real-crml-algo-"),
                roleArn=role_arn,
                trainingContainerConfig={"imageUri": image_uri},
                tags={"sim2real": CHECK},
            )["configuredModelAlgorithmArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(
        lambda: crml.delete_configured_model_algorithm(configuredModelAlgorithmArn=arn),
        "ResourceNotFoundException",
    ))
    return _shaped(arn, _algorithm_arn(ctx), "the configured model algorithm ARN")


def _membership(ctx, cr) -> str:
    """The creator's membership of a collaboration of this account alone."""
    collab_id = cr.create_collaboration(
        name=ctx.unique_name("sim2real-crml-collab-"),
        description="inference job environment",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="creator",
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]["id"]
    # Deleting the collaboration also removes the creator's membership.
    ctx.on_cleanup(_teardown(
        lambda: cr.delete_collaboration(collaborationIdentifier=collab_id),
        "ResourceNotFoundException",
    ))
    _shaped(collab_id, _UUID, "the collaboration id")
    return _shaped(cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK},
    )["membership"]["id"], _UUID, "the membership id")


def _association(ctx, crml, membership_id: str, algo_arn: str) -> str:
    arn = crml.create_configured_model_algorithm_association(
        membershipIdentifier=membership_id, configuredModelAlgorithmArn=algo_arn,
        name=ctx.unique_name("sim2real-crml-infer-"), tags={"sim2real": CHECK},
    )["configuredModelAlgorithmAssociationArn"]
    ctx.on_cleanup(_teardown(
        lambda: crml.delete_configured_model_algorithm_association(
            membershipIdentifier=membership_id, configuredModelAlgorithmAssociationArn=arn),
        "ResourceNotFoundException",
    ))
    return _shaped(arn, _association_arn(ctx, membership_id),
                   "the configured model algorithm association ARN")


def _job_names(crml, membership_id: str) -> set:
    return {
        j["name"]
        for page in crml.get_paginator("list_trained_model_inference_jobs").paginate(
            membershipIdentifier=membership_id)
        for j in page["trainedModelInferenceJobs"]
    }


# The collaboration names no member who pays for inference, so a request that passes
# validation is refused there and no job can start.
_NO_PAYER = (
    "ValidationException",
    "Expected only one payer in collaboration for MODEL_INFERENCE, but found 0."
    "Please create another collaboration with only one payer for MODEL_INFERENCE.",
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An inference job request carries at most 16 environment variables: 17 are refused as a
    length violation, while 16 pass validation and meet the collaboration's payer rule instead.
    """
    iam = ctx.client("iam")
    ecr = ctx.client("ecr")
    cr = ctx.client("cleanrooms")
    crml = ctx.client("cleanroomsml")
    # The refused request must reach the service rather than stop in the client.
    raw = ctx.client("cleanroomsml", config=Config(parameter_validation=False))

    role_arn, image_uri = _algorithm_source(ctx, iam, ecr)
    algo_arn = _algorithm(ctx, crml, role_arn, image_uri)
    membership_id = _membership(ctx, cr)
    assoc_arn = _association(ctx, crml, membership_id, algo_arn)
    scope = f"arn:aws:cleanrooms-ml:{ctx.region}:{ctx.account}:membership/{membership_id}"
    # Neither the trained model nor the input channel exists: nothing can be trained or run.
    model_arn = f"{scope}/trained-model/{ctx.unique_name('sim2real-missing-model-')}"
    channel_arn = f"{scope}/ml-input-channel/{ctx.unique_name('sim2real-missing-channel-')}"

    def start(name: str, environment: dict, accept: str):
        return lambda: raw.start_trained_model_inference_job(
            membershipIdentifier=membership_id, name=name,
            trainedModelArn=model_arn, configuredModelAlgorithmAssociationArn=assoc_arn,
            resourceConfig={"instanceType": "ml.m5.large", "instanceCount": 1},
            outputConfiguration={"accept": accept, "members": [{"accountId": ctx.account}]},
            dataSource={"mlInputChannelArn": channel_arn},
            environment=environment, tags={"sim2real": CHECK},
        )

    def undo_job(result):
        return _teardown(
            lambda: crml.cancel_trained_model_inference_job(
                membershipIdentifier=membership_id,
                trainedModelInferenceJobArn=result["trainedModelInferenceJobArn"]),
            "ResourceNotFoundException",
        )

    over = ctx.unique_name("sim2real-crml-env17-")
    seventeen = {f"VAR_{i:02d}": str(i) for i in range(17)}
    got = _refusal(ctx, start(over, seventeen, "application/json"), undo_job)
    assert got == ("ValidationException", (
        "1 validation error detected: Value at 'environment' failed to satisfy constraint: "
        "Member must have length less than or equal to 16"
    )), f"an inference job with 17 environment variables was answered {got!r}"

    at_limit = ctx.unique_name("sim2real-crml-env16-")
    sixteen = {f"VAR_{i:02d}": str(i) for i in range(16)}
    got = _refusal(ctx, start(at_limit, sixteen, "application/json"), undo_job)
    assert got == _NO_PAYER, (
        f"an inference job with 16 environment variables was answered {got!r}, "
        f"not the payer refusal {_NO_PAYER!r} that follows validation"
    )

    stray = sorted(_job_names(crml, membership_id) & {over, at_limit})
    assert stray == [], f"refused inference jobs are listed in the membership: {stray!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
