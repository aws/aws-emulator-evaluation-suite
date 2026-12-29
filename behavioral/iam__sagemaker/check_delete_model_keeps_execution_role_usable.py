"""delete-model-keeps-execution-role-usable."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-model-keeps-execution-role-usable"
GROUP = "model-lifecycle"
SERVICES = ["iam", "sagemaker"]

# SageMaker refuses OCI manifests for a model image; it takes Docker image manifest v2 schema 2.
_DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"
_DOCKER_CONFIG = "application/vnd.docker.container.image.v1+json"
_DOCKER_LAYER = "application/vnd.docker.image.rootfs.diff.tar.gzip"
_ROLE_ATTEMPTS = 10


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused_once_deleted(read) -> tuple[str, str]:
    """The refusal ``read`` returns once a delete is visible; a read still answering is retried."""
    for attempt in range(_ROLE_ATTEMPTS):
        try:
            read()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"the model still describes after {_ROLE_ATTEMPTS} reads following its delete")


def _upload(ecr, repo: str, blob: bytes) -> str:
    digest = f"sha256:{hashlib.sha256(blob).hexdigest()}"
    upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload_id, partFirstByte=0,
                          partLastByte=len(blob) - 1, layerPartBlob=blob)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload_id, layerDigests=[digest])
    return digest


def _publish_serving_image(ecr, repo: str) -> None:
    """A Docker image of one file the check writes, tagged ``serve``."""
    archive = io.BytesIO()
    body = b"inference entrypoint placeholder\n"
    with tarfile.open(fileobj=archive, mode="w") as tar:
        entry = tarfile.TarInfo("opt/program/README")
        entry.size = len(body)
        tar.addfile(entry, io.BytesIO(body))
    plain = archive.getvalue()
    layer = gzip.compress(plain, mtime=0)
    config = json.dumps({
        "architecture": "amd64", "os": "linux",
        "rootfs": {"type": "layers", "diff_ids": [f"sha256:{hashlib.sha256(plain).hexdigest()}"]},
    }).encode()
    manifest = {
        "schemaVersion": 2, "mediaType": _DOCKER_MANIFEST,
        "config": {"mediaType": _DOCKER_CONFIG, "digest": _upload(ecr, repo, config),
                   "size": len(config)},
        "layers": [{"mediaType": _DOCKER_LAYER, "digest": _upload(ecr, repo, layer),
                    "size": len(layer)}],
    }
    ecr.put_image(repositoryName=repo, imageManifest=json.dumps(manifest),
                  imageManifestMediaType=_DOCKER_MANIFEST, imageTag="serve")


def _make_model(sm, name: str, role_arn: str, image: str) -> None:
    """CreateModel; a role IAM has not yet made assumable by SageMaker is retried."""
    for attempt in range(_ROLE_ATTEMPTS):
        try:
            sm.create_model(ModelName=name, ExecutionRoleArn=role_arn,
                            PrimaryContainer={"Image": image},
                            Tags=[{"Key": "sim2real", "Value": CHECK}])
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == _ROLE_ATTEMPTS - 1:
                raise
            time.sleep(min(2 ** attempt, 20))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteModel removes only the model: its execution role and the role's inline policy remain
    unchanged in IAM, and the same role backs a new model created under the freed name.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_DeleteModel.html
    """
    ecr = ctx.client("ecr")
    iam = ctx.client("iam")
    sm = ctx.client("sagemaker")

    repo = ctx.unique_name("sim2real-xsvc-mdlimg-").lower()
    repo_info = ecr.create_repository(repositoryName=repo,
                                      tags=[{"Key": "sim2real", "Value": CHECK}])["repository"]
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))
    _publish_serving_image(ecr, repo)
    image = f"{repo_info['repositoryUri']}:serve"

    role = ctx.unique_name("sim2real-xsvc-mdlrole-")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]})
    made = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    pull = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
        {"Effect": "Allow", "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
                                       "ecr:BatchCheckLayerAvailability"],
         "Resource": repo_info["repositoryArn"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="image-pull", PolicyDocument=json.dumps(pull))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="image-pull"), "NoSuchEntity"))

    model = ctx.unique_name("sim2real-xsvc-mdl-")
    ctx.on_cleanup(_teardown(lambda: sm.delete_model(ModelName=model), "ValidationException"))
    _make_model(sm, model, made["Arn"], image)
    first = sm.describe_model(ModelName=model)
    assert first["ExecutionRoleArn"] == made["Arn"], (
        f"the model runs as {first['ExecutionRoleArn']!r}, not the role it was created with")

    sm.delete_model(ModelName=model)
    gone = _refused_once_deleted(lambda: sm.describe_model(ModelName=model))
    assert gone == ("ValidationException", f'Could not find model "{model}".'), (
        f"DescribeModel after DeleteModel answered {gone!r}")

    kept = iam.get_role(RoleName=role)["Role"]
    assert (kept["Arn"], kept["RoleId"]) == (made["Arn"], made["RoleId"]), (
        f"the role after DeleteModel is {kept['Arn']!r} with a different id or ARN")
    assert kept["AssumeRolePolicyDocument"] == json.loads(trust), (
        f"the role's trust policy changed to {kept['AssumeRolePolicyDocument']!r}")
    policy = iam.get_role_policy(RoleName=role, PolicyName="image-pull")["PolicyDocument"]
    assert policy == pull, f"the role's inline policy after DeleteModel reads {policy!r}"

    _make_model(sm, model, made["Arn"], image)
    second = sm.describe_model(ModelName=model)
    assert second["ExecutionRoleArn"] == made["Arn"], (
        f"the recreated model runs as {second['ExecutionRoleArn']!r}")
    assert second["PrimaryContainer"]["Image"] == image, (
        f"the recreated model serves {second['PrimaryContainer']['Image']!r}, not {image!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
