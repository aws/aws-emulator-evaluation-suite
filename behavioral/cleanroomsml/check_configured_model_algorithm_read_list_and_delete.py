"""configured-model-algorithm-read-list-and-delete."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configured-model-algorithm-read-list-and-delete"
GROUP = "resource-lifecycle"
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


def _listed(crml) -> dict:
    return {a["configuredModelAlgorithmArn"]: a
            for page in crml.get_paginator("list_configured_model_algorithms").paginate()
            for a in page["configuredModelAlgorithms"]}


def _list_until(crml, arn: str, present: bool) -> dict:
    """The listing once ``arn`` is in it (or out of it), allowing the list to catch up."""
    for attempt in range(8):
        listed = _listed(crml)
        if (arn in listed) == present:
            return listed
        time.sleep(min(2 ** attempt, 10))
    state = "listed" if present else "unlisted"
    raise AssertionError(f"the algorithm never became {state}; {len(listed)} algorithm(s) are listed")


def _read_after_delete(crml, arn: str) -> tuple[str, str]:
    """The refusal a read of the deleted algorithm answers, allowing the delete to settle."""
    for attempt in range(8):
        try:
            crml.get_configured_model_algorithm(configuredModelAlgorithmArn=arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the deleted algorithm still reads back after every attempt")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A configured model algorithm reads back with its training container, entrypoint, arguments,
    metric definitions, role and tags, is listed with its name and description, and once deleted
    reads as not found and drops out of the list."""
    ecr = ctx.client("ecr")
    iam = ctx.client("iam")
    crml = ctx.client("cleanroomsml")

    repo = ctx.unique_name("sim2real-behav-crml-cma-")
    repo_info = ecr.create_repository(
        repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=repo, force=True), "RepositoryNotFoundException"
    ))
    _push_image(ecr, repo, "train")

    role_name = ctx.unique_name("sim2real-behav-crml-cma-")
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

    name = ctx.unique_name("sim2real-behav-crml-cma-")
    description = "training container with two metrics"
    container = {
        "imageUri": f"{repo_info['repositoryUri']}:train",
        "entrypoint": ["python3", "/opt/ml/train.py"],
        "arguments": ["--epochs", "3"],
        "metricDefinitions": [
            {"name": "train:loss", "regex": "loss=([0-9.]+)"},
            {"name": "validation:auc", "regex": "auc=([0-9.]+)"},
        ],
    }
    algo_arn = _create_algorithm(
        crml, name=name, description=description, roleArn=role_arn,
        trainingContainerConfig=container, tags={"sim2real": CHECK, "purpose": "read-back"},
    )
    ctx.on_cleanup(_teardown(
        lambda: crml.delete_configured_model_algorithm(configuredModelAlgorithmArn=algo_arn),
        "ResourceNotFoundException",
    ))
    expected_arn_prefix = f"arn:aws:cleanrooms-ml:{ctx.region}:{ctx.account}:configured-model-algorithm/"
    assert algo_arn.startswith(expected_arn_prefix) and len(algo_arn) > len(expected_arn_prefix), (
        f"the algorithm ARN has an unexpected form: {algo_arn!r}"
    )

    got = crml.get_configured_model_algorithm(configuredModelAlgorithmArn=algo_arn)
    assert got["name"] == name, f"the algorithm read back named {got['name']!r}, expected {name!r}"
    assert got["description"] == description, f"description read back as {got.get('description')!r}"
    assert got["roleArn"] == role_arn, f"role read back as {got['roleArn']!r}, expected {role_arn!r}"
    assert got["trainingContainerConfig"] == container, (
        f"training container read back as {got['trainingContainerConfig']!r}, expected {container!r}"
    )
    assert "inferenceContainerConfig" not in got, (
        f"an inference container was reported though none was given: {got['inferenceContainerConfig']!r}"
    )
    assert got["tags"] == {"sim2real": CHECK, "purpose": "read-back"}, f"tags read back as {got['tags']!r}"

    listed = _list_until(crml, algo_arn, present=True)
    summary = listed[algo_arn]
    assert (summary["name"], summary.get("description")) == (name, description), (
        f"the listed summary has name and description {(summary['name'], summary.get('description'))!r}"
    )

    crml.delete_configured_model_algorithm(configuredModelAlgorithmArn=algo_arn)
    code, message = _read_after_delete(crml, algo_arn)
    assert code == "ResourceNotFoundException", f"reading the deleted algorithm gave {code!r}: {message!r}"
    expected = f"Configured Model Algorithm: {algo_arn} not found."
    assert message == expected, f"reading the deleted algorithm gave {message!r}, expected {expected!r}"
    _list_until(crml, algo_arn, present=False)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
