"""model-algorithm-image-uri-over-255-rejected."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "model-algorithm-image-uri-over-255-rejected"
GROUP = "validation"
SERVICES = ["cleanroomsml"]

_URI_LIMIT = 255


def _refusal(fn):
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was accepted where a refusal was expected: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _upload_blob(ecr, repo_name, blob):
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo_name)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo_name, uploadId=upload,
        partFirstByte=0, partLastByte=len(blob) - 1, layerPartBlob=blob,
    )
    ecr.complete_layer_upload(repositoryName=repo_name, uploadId=upload, layerDigests=[digest])
    return {"size": len(blob), "digest": digest}


def _push_image(ecr, repo_name):
    """Pushes a one-layer image holding a single written file, tagged latest."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        body = b"placeholder training payload\n"
        info = tarfile.TarInfo("opt/ml/code/README")
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body))
    layer_tar = raw.getvalue()
    layer = _upload_blob(ecr, repo_name, gzip.compress(layer_tar, mtime=0))
    config = json.dumps({
        "architecture": "amd64", "os": "linux", "config": {},
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(layer_tar).hexdigest()]},
    }).encode()
    cfg = _upload_blob(ecr, repo_name, config)
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json", **cfg},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", **layer}],
    }
    ecr.put_image(repositoryName=repo_name, imageManifest=json.dumps(manifest), imageTag="latest")


def _create_algorithm(crml, **kwargs):
    # A role created moments ago is refused as access denied until it reaches the service.
    delay = 2.0
    for attempt in range(10):
        try:
            return crml.create_configured_model_algorithm(**kwargs)["configuredModelAlgorithmArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _until(ctx, read, done, what):
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {value!r}")
        time.sleep(2.0)


def _own_algorithms(crml, wanted):
    seen = {}
    for page in crml.get_paginator("list_configured_model_algorithms").paginate():
        for item in page["configuredModelAlgorithms"]:
            if item["name"] in wanted:
                seen[item["name"]] = item["configuredModelAlgorithmArn"]
    return seen


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A configured model algorithm takes a training image URI of exactly 255 characters and stores it,
    while the same URI one character longer is refused with ValidationException and nothing is created.
    """
    ecr = ctx.client("ecr")
    iam = ctx.client("iam")
    crml = ctx.client("cleanroomsml")

    registry = urlparse(ecr.get_authorization_token()["authorizationData"][0]["proxyEndpoint"]).netloc
    assert registry, "the registry endpoint carried no host"
    stem = ctx.unique_name("sim2real-crml-img-").lower()
    name_len = _URI_LIMIT - len(registry) - 1
    assert len(stem) < name_len <= 256, f"registry host {registry!r} leaves {name_len} characters for the name"
    repo_name = stem + "-" + "r" * (name_len - len(stem) - 1)

    repo = ecr.create_repository(repositoryName=repo_name, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda n=repo_name: ecr.delete_repository(repositoryName=n, force=True),
        "RepositoryNotFoundException",
    ))
    image_uri = repo["repository"]["repositoryUri"]
    repo_arn = repo["repository"]["repositoryArn"]
    assert image_uri == f"{registry}/{repo_name}", f"repository URI {image_uri!r} is not under {registry!r}"
    assert len(image_uri) == _URI_LIMIT, f"image URI is {len(image_uri)} characters, want {_URI_LIMIT}"
    _push_image(ecr, repo_name)

    role_name = ctx.unique_name("sim2real-crml-algo-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "cleanrooms-ml.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    pull = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
        {"Effect": "Allow",
         "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"],
         "Resource": repo_arn},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName="pull-own-image", PolicyDocument=json.dumps(pull))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="pull-own-image"), "NoSuchEntity"
    ))

    kept_name = ctx.unique_name("sim2real-crml-algo-at-limit-")
    kept_arn = _create_algorithm(
        crml, name=kept_name, roleArn=role_arn,
        trainingContainerConfig={"imageUri": image_uri}, tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda a=kept_arn: crml.delete_configured_model_algorithm(configuredModelAlgorithmArn=a),
        "ResourceNotFoundException",
    ))
    stored = crml.get_configured_model_algorithm(configuredModelAlgorithmArn=kept_arn)
    assert stored["trainingContainerConfig"]["imageUri"] == image_uri, (
        f"stored image URI differs from the one sent: {stored['trainingContainerConfig']!r}"
    )
    assert stored["name"] == kept_name, f"stored name {stored['name']!r}"

    refused_name = ctx.unique_name("sim2real-crml-algo-over-limit-")
    over_uri = image_uri + "s"

    def _drop_if_created(n=refused_name):
        for arn in _own_algorithms(crml, {n}).values():
            crml.delete_configured_model_algorithm(configuredModelAlgorithmArn=arn)

    ctx.on_cleanup(_drop_if_created)
    got = _refusal(lambda: crml.create_configured_model_algorithm(
        name=refused_name, roleArn=role_arn,
        trainingContainerConfig={"imageUri": over_uri}, tags={"sim2real": CHECK},
    ))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'trainingContainerConfig.imageUri' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_URI_LIMIT}",
    ), f"a {len(over_uri)}-character image URI was answered {got!r}"

    listed = _until(
        ctx, lambda: _own_algorithms(crml, {kept_name, refused_name}),
        lambda v: kept_name in v, "the algorithm at the limit never listed",
    )
    assert listed == {kept_name: kept_arn}, f"own algorithms listed after the refusal: {sorted(listed)!r}"

    crml.delete_configured_model_algorithm(configuredModelAlgorithmArn=kept_arn)
    def _read_deleted():
        try:
            return crml.get_configured_model_algorithm(configuredModelAlgorithmArn=kept_arn)["name"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return None

    _until(ctx, _read_deleted, lambda v: v is None, "the deleted algorithm still reads")
    gone = _refusal(lambda: crml.get_configured_model_algorithm(configuredModelAlgorithmArn=kept_arn))
    assert gone == (
        "ResourceNotFoundException", f"Configured Model Algorithm: {kept_arn} not found."
    ), f"reading the deleted algorithm answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
