"""create-model-refuses-tag-the-repository-does-not-hold."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-model-refuses-tag-the-repository-does-not-hold"
GROUP = "image-resolution"
SERVICES = ["ecr", "sagemaker"]

_CONFIG_TYPE = "application/vnd.docker.container.image.v1+json"
_LAYER_TYPE = "application/vnd.docker.image.rootfs.diff.tar.gzip"
_MANIFEST_TYPE = "application/vnd.docker.distribution.manifest.v2+json"
_PULL_ACTIONS = ["ecr:BatchCheckLayerAvailability", "ecr:GetDownloadUrlForLayer", "ecr:BatchGetImage"]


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
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _blob(ecr, repo: str, data: bytes) -> str:
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(data) - 1, layerPartBlob=data)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return digest


def _push_image(ecr, repo: str, note: bytes, tag: str) -> str:
    """Push a one-layer image holding only ``note`` under ``tag`` and return its digest."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        info = tarfile.TarInfo("model-note.txt")
        info.size = len(note)
        tar.addfile(info, io.BytesIO(note))
    layer_tar = raw.getvalue()
    layer = gzip.compress(layer_tar, mtime=0)
    config = json.dumps({
        "architecture": "amd64", "os": "linux", "config": {},
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(layer_tar).hexdigest()]},
    }, sort_keys=True).encode()
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": _MANIFEST_TYPE,
        "config": {"mediaType": _CONFIG_TYPE, "size": len(config), "digest": _blob(ecr, repo, config)},
        "layers": [{"mediaType": _LAYER_TYPE, "size": len(layer), "digest": _blob(ecr, repo, layer)}],
    })
    put = ecr.put_image(repositoryName=repo, imageManifest=manifest,
                        imageManifestMediaType=_MANIFEST_TYPE, imageTag=tag)
    return put["image"]["imageId"]["imageDigest"]


def _role_policy(repo_arns: list[str]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
        {"Effect": "Allow", "Action": _PULL_ACTIONS, "Resource": repo_arns},
    ]})


def _create_model(sm, name: str, role_arn: str, image: str) -> dict:
    """CreateModel, waiting out only the propagation of the freshly created role."""
    for attempt in range(10):
        try:
            return sm.create_model(
                ModelName=name, ExecutionRoleArn=role_arn, PrimaryContainer={"Image": image},
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateModel resolves the image tag in ECR: a tag the repository does not hold is refused
    while a held tag is accepted, and the refused tag is accepted once it is pushed.
    """
    ecr = ctx.client("ecr")
    iam = ctx.client("iam")
    sm = ctx.client("sagemaker")

    name = ctx.unique_name("sim2real-xsvc-tags-")
    made = ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=name, force=True),
                             "RepositoryNotFoundException"))
    repo = made["repository"]
    _push_image(ecr, name, b"first model build\n", "stable")
    held = f"{repo['repositoryUri']}:stable"
    missing = f"{repo['repositoryUri']}:candidate"

    role = ctx.unique_name("sim2real-xsvc-smrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="pull-scope",
                        PolicyDocument=_role_policy([repo["repositoryArn"]]))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="pull-scope"),
                             "NoSuchEntity"))

    held_model = ctx.unique_name("sim2real-xsvc-held-")
    _create_model(sm, held_model, role_arn, held)
    ctx.on_cleanup(lambda: sm.delete_model(ModelName=held_model))
    shown = sm.describe_model(ModelName=held_model)["PrimaryContainer"]["Image"]
    assert shown == held, f"the model on the held tag holds image {shown!r}"

    missing_model = ctx.unique_name("sim2real-xsvc-miss-")
    got = _refusal(lambda: sm.create_model(
        ModelName=missing_model, ExecutionRoleArn=role_arn, PrimaryContainer={"Image": missing},
        Tags=[{"Key": "sim2real", "Value": CHECK}]))
    expected = ("ValidationException", f"Requested image {missing} not found.")
    assert got == expected, f"the unheld tag was refused with {got!r}, expected {expected!r}"
    got = _refusal(lambda: sm.describe_model(ModelName=missing_model))
    assert got == ("ValidationException", f'Could not find model "{missing_model}".'), (
        f"the refused model reads back as {got!r}"
    )

    _push_image(ecr, name, b"second model build\n", "candidate")
    _create_model(sm, missing_model, role_arn, missing)
    ctx.on_cleanup(lambda: sm.delete_model(ModelName=missing_model))
    shown = sm.describe_model(ModelName=missing_model)["PrimaryContainer"]["Image"]
    assert shown == missing, f"once the tag is pushed, the model holds image {shown!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
