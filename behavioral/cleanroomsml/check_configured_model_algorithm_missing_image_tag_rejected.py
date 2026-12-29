"""configured-model-algorithm-missing-image-tag-rejected."""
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

CHECK = "configured-model-algorithm-missing-image-tag-rejected"
GROUP = "image-reference"
SERVICES = ["cleanroomsml"]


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


def _push_image(ecr, repo: str, tag: str) -> str:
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
    _tag(ecr, repo, json.dumps(manifest), tag)
    return json.dumps(manifest)


def _tag(ecr, repo: str, manifest: str, tag: str) -> None:
    ecr.put_image(
        repositoryName=repo, imageManifest=manifest, imageTag=tag,
        imageManifestMediaType="application/vnd.docker.distribution.manifest.v2+json",
    )


def _source(ctx, iam, ecr) -> tuple[str, str, str]:
    """(repository name, repository URI, role ARN): a repository and a role that pulls from it."""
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
    return repo, repo_uri, role_arn


def _algorithm_arn(ctx) -> str:
    return (rf"arn:aws[-a-z]*:cleanrooms-ml:{re.escape(ctx.region)}:{ctx.account}:"
            r"configured-model-algorithm/[-a-zA-Z0-9_/.]+")


def _create(crml, name: str, role_arn: str, image_uri: str) -> str:
    return crml.create_configured_model_algorithm(
        name=name, roleArn=role_arn, trainingContainerConfig={"imageUri": image_uri},
        tags={"sim2real": CHECK},
    )["configuredModelAlgorithmArn"]


def _delete(crml, arn: str):
    return _teardown(
        lambda: crml.delete_configured_model_algorithm(configuredModelAlgorithmArn=arn),
        "ResourceNotFoundException",
    )


def _listed_names(crml) -> set:
    return {
        a["name"]
        for page in crml.get_paginator("list_configured_model_algorithms").paginate()
        for a in page["configuredModelAlgorithms"]
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A configured model algorithm's training image must exist when it is created: a tag absent
    from the repository is refused and nothing is listed, and the same request succeeds once pushed.
    """
    iam = ctx.client("iam")
    ecr = ctx.client("ecr")
    crml = ctx.client("cleanroomsml")

    repo, repo_uri, role_arn = _source(ctx, iam, ecr)
    manifest = _push_image(ecr, repo, "v1")

    present_name = ctx.unique_name("sim2real-crml-algo-ok-")
    # A new role becomes assumable by the service only after IAM propagates it.
    for attempt in range(10):
        try:
            present_arn = _create(crml, present_name, role_arn, f"{repo_uri}:v1")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_delete(crml, present_arn))
    _shaped(present_arn, _algorithm_arn(ctx), "the algorithm ARN from the pushed tag")
    read = crml.get_configured_model_algorithm(configuredModelAlgorithmArn=present_arn)
    assert (read["name"], read["trainingContainerConfig"]["imageUri"]) == (
        present_name, f"{repo_uri}:v1"), (
        f"the algorithm created from the pushed tag reads back name {read['name']!r} and "
        f"image {read['trainingContainerConfig']['imageUri']!r}"
    )

    absent_name = ctx.unique_name("sim2real-crml-algo-v2-")
    got = _refusal(
        ctx, lambda: _create(crml, absent_name, role_arn, f"{repo_uri}:v2"),
        lambda arn: _delete(crml, arn),
    )
    assert got == ("ValidationException", (
        "Failed to call ecr:BatchGetImage with reason : ImageNotFound-Requested image not found, "
        f"on registry ID: {ctx.account}, repository name: {repo}. Please provide a valid Image URI."
    )), f"an algorithm naming a tag the repository does not hold was answered {got!r}"
    # A new algorithm may reach the list only after a short delay.
    for attempt in range(10):
        listed = _listed_names(crml)
        if present_name in listed or attempt == 9:
            break
        time.sleep(2)
    assert present_name in listed and absent_name not in listed, (
        f"expected {present_name!r} listed and {absent_name!r} not; "
        f"own names listed: {sorted(n for n in listed if n in (present_name, absent_name))!r}"
    )

    _tag(ecr, repo, manifest, "v2")
    restored_arn = _create(crml, absent_name, role_arn, f"{repo_uri}:v2")
    ctx.on_cleanup(_delete(crml, restored_arn))
    _shaped(restored_arn, _algorithm_arn(ctx), "the algorithm ARN once the tag was pushed")
    read = crml.get_configured_model_algorithm(configuredModelAlgorithmArn=restored_arn)
    assert read["trainingContainerConfig"]["imageUri"] == f"{repo_uri}:v2", (
        f"the algorithm created once the tag was pushed reads back image "
        f"{read['trainingContainerConfig']['imageUri']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
