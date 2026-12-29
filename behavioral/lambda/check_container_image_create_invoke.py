"""container-image-create-invoke."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import subprocess
import tarfile
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools


CHECK = "container-image-create-invoke"
GROUP = "packaging"
SERVICES = ["lambda"]


_BASIC_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _role_arn(ctx):
    """An execution role this check creates, with the basic CloudWatch Logs policy."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-behav-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _unless_gone(lambda: iam.delete_role(RoleName=role_name)))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_BASIC_EXEC_POLICY)
    ctx.on_cleanup(
        lambda: _unless_gone(
            lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=_BASIC_EXEC_POLICY)
        )
    )
    return arn


def _create_function(lam, **kwargs):
    """CreateFunction, retrying only while the freshly created role is not yet assumable."""
    deadline = time.monotonic() + 90
    while True:
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response.get("Error", {})
            propagating = (
                err.get("Code") == "InvalidParameterValueException"
                and "cannot be assumed" in err.get("Message", "")
            )
            if not propagating or time.monotonic() >= deadline:
                raise
            time.sleep(3)


def _unless_gone(call):
    """Teardown: an IAM role or attachment that is already gone is fine; anything else raises."""
    try:
        call()
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchEntity":
            raise

def _cleanup_fn(ctx, lam, name):
    """Run every delete; only an already-absent resource is tolerated, anything else is raised
    naming the step after the others have run."""
    steps = [
        ("DeleteFunctionUrlConfig", lambda: lam.delete_function_url_config(FunctionName=name)),
        ("DeleteFunction", lambda: lam.delete_function(FunctionName=name)),
        ("DeleteLogGroup",
         lambda: ctx.client("logs").delete_log_group(logGroupName=f"/aws/lambda/{name}")),
    ]
    failed = []
    for label, step in steps:
        try:
            step()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                failed.append(f"{label}: {exc}")
        except Exception as exc:  # noqa: BLE001 - collected and raised below
            failed.append(f"{label}: {exc!r}")
    if failed:
        raise RuntimeError(f"cleanup of {name} failed: {'; '.join(failed)}")


def _wait_active(lam, fn, timeout_s=60):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = lam.get_function_configuration(FunctionName=fn)
        if last["State"] == "Failed":
            raise AssertionError(
                f"Function {fn} entered Failed: {last.get('StateReason')}"
            )
        if last["State"] == "Active":
            return
        time.sleep(1.0)
    raise AssertionError(f"{fn} Active not met within {timeout_s}s. Last: {last!r}")


def _invoke_sync(lam, fn, payload):
    resp = lam.invoke(
        FunctionName=fn,
        InvocationType="RequestResponse",
        Payload=json.dumps(payload).encode(),
    )
    body = resp["Payload"].read()
    if resp.get("FunctionError"):
        raise AssertionError(
            f"Function {fn} returned FunctionError={resp['FunctionError']}: {body.decode()[:500]}"
        )
    return json.loads(body) if body else None


_MANIFEST_V2 = "application/vnd.docker.distribution.manifest.v2+json"
_CONFIG_MEDIA = "application/vnd.docker.container.image.v1+json"
_LAYER_MEDIA = "application/vnd.docker.image.rootfs.diff.tar.gzip"
#: UploadLayerPart takes parts of at most 10 MiB.
_PART_BYTES = 8 * 1024 * 1024


def _digest(data):
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _layer(entries):
    """A gzip(tar) rootfs layer, byte-reproducible; returns (compressed, uncompressed)."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        dirs = set()
        for path, payload, mode in entries:
            # Lambda refuses a layer whose file has no entry for its parent directory.
            parts = path.split("/")[:-1]
            for depth in range(1, len(parts) + 1):
                parent = "/".join(parts[:depth])
                if parent in ("", ".") or parent in dirs:
                    continue
                dirs.add(parent)
                folder = tarfile.TarInfo(name=parent)
                folder.type = tarfile.DIRTYPE
                folder.mode = 0o755
                folder.mtime = 0
                tar.addfile(folder)
            info = tarfile.TarInfo(name=path)
            info.size = len(payload)
            info.mtime = 0
            info.mode = mode
            tar.addfile(info, io.BytesIO(payload))
    tar_bytes = raw.getvalue()
    return gzip.compress(tar_bytes, mtime=0), tar_bytes


def _push_blob(ecr, repo, data):
    """Upload one blob through the ECR API (InitiateLayerUpload / UploadLayerPart parts /
    CompleteLayerUpload); return its digest."""
    digest = _digest(data)
    upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    for first in range(0, len(data), _PART_BYTES):
        part = data[first:first + _PART_BYTES]
        ecr.upload_layer_part(
            repositoryName=repo, uploadId=upload_id, partFirstByte=first,
            partLastByte=first + len(part) - 1, layerPartBlob=part,
        )
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload_id, layerDigests=[digest])
    return digest


def _put_image(ecr, repo, repo_uri, config, layers):
    """Push the config blob and a schema-2 manifest over already-pushed *layers*
    [(media_type, size, digest)]; return the digest-pinned image URI."""
    config_bytes = json.dumps(config, separators=(",", ":")).encode()
    config_digest = _push_blob(ecr, repo, config_bytes)
    manifest = {
        "schemaVersion": 2,
        "mediaType": _MANIFEST_V2,
        "config": {"mediaType": _CONFIG_MEDIA, "size": len(config_bytes), "digest": config_digest},
        "layers": [{"mediaType": m, "size": s, "digest": d} for m, s, d in layers],
    }
    digest = ecr.put_image(
        repositoryName=repo, imageManifest=json.dumps(manifest),
        imageManifestMediaType=_MANIFEST_V2,
    )["image"]["imageId"]["imageDigest"]
    return f"{repo_uri}@{digest}"


def _create_repo(ctx, ecr):
    """A private repository this check owns: Lambda takes Code.ImageUri only from a private ECR
    repository in the function's own account and Region."""
    repo = ctx.unique_name("sim2real-behav-img-")
    repo_uri = ecr.create_repository(
        repositoryName=repo, tags=[{"Key": "sim2real-check", "Value": CHECK}]
    )["repository"]["repositoryUri"]
    ctx.on_cleanup(lambda: _delete_repo(ecr, repo))
    return repo, repo_uri


def _delete_repo(ecr, repo):
    try:
        ecr.delete_repository(repositoryName=repo, force=True)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "RepositoryNotFoundException":
            raise


_PUBLIC_REPO = "lambda/provided"
_PUBLIC_TAG = "al2023"
# The Runtime Interface Client in bash, using the base image's own curl: it hands every event
# back unchanged as the invocation response.
_BOOTSTRAP = r'''#!/usr/bin/bash
set -uo pipefail
API="http://${AWS_LAMBDA_RUNTIME_API}/2018-06-01/runtime"
while true; do
  curl -sS -D /tmp/hdr -o /tmp/evt "$API/invocation/next"
  RID=$(tr -d '\r' < /tmp/hdr | awk 'tolower($1)=="lambda-runtime-aws-request-id:"{print $2}')
  curl -sS -X POST --data-binary @/tmp/evt "$API/invocation/$RID/response" >/dev/null
done
'''


def _public_base_image(ctx, image: str, platform: str = "linux/amd64") -> tuple[bytes, dict[str, bytes]]:
    """A public base image as an image manifest and its blobs. The local docker daemon pulls and
    saves the image; each layer is gzip-compressed (mtime 0), so the config's diff ids hold."""
    require_tools("docker")
    env = ctx.subprocess_env()
    # side-channel: the docker daemon pulls the public base image whose programs the check runs
    pull = ["docker", "pull", "--quiet", "--platform", platform, image]
    subprocess.run(pull, env=env, check=True, capture_output=True, timeout=600)
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "image.tar")
        save = ["docker", "save", "--output", path, image]
        subprocess.run(save, env=env, check=True, capture_output=True, timeout=600)
        with tarfile.open(path) as tar:
            entry = json.load(tar.extractfile("manifest.json"))[0]
            config = tar.extractfile(entry["Config"]).read()
            layers = []
            for name in entry["Layers"]:
                data = tar.extractfile(name).read()
                layers.append(data if data[:2] == b"\x1f\x8b" else gzip.compress(data, mtime=0))

    def _ref(media_type: str, data: bytes) -> dict:
        return {"mediaType": media_type, "size": len(data), "digest": "sha256:" + hashlib.sha256(data).hexdigest()}

    config_ref = _ref("application/vnd.docker.container.image.v1+json", config)
    layer_refs = [_ref("application/vnd.docker.image.rootfs.diff.tar.gzip", data) for data in layers]
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": config_ref,
        "layers": layer_refs,
    }
    blobs = {config_ref["digest"]: config, **{ref["digest"]: data for ref, data in zip(layer_refs, layers)}}
    return json.dumps(manifest).encode(), blobs


def _public_base(ctx):
    """The linux/amd64 config and layers of public.ecr.aws/lambda/provided:al2023, from the local
    docker daemon; its first layer carries bash, curl, tr and awk."""
    body, blobs = _public_base_image(ctx, f"public.ecr.aws/{_PUBLIC_REPO}:{_PUBLIC_TAG}")
    manifest = json.loads(body)
    layers = [(desc["mediaType"], blobs[desc["digest"]]) for desc in manifest["layers"]]
    return json.loads(blobs[manifest["config"]["digest"]]), layers


def _runnable_image(ctx, ecr, repo, repo_uri):
    """The public provided:al2023 base plus one layer holding the echo bootstrap, pushed through
    the ECR API; return its digest-pinned URI."""
    base_config, base_layers = _public_base(ctx)
    layers = [(media, len(blob), _push_blob(ecr, repo, blob)) for media, blob in base_layers]
    gz, tar_bytes = _layer([("./var/task/bootstrap", _BOOTSTRAP.encode(), 0o755)])
    layers.append((_LAYER_MEDIA, len(gz), _push_blob(ecr, repo, gz)))
    config = json.loads(json.dumps(base_config))
    config["config"]["Entrypoint"] = ["/var/task/bootstrap"]
    config["config"]["Cmd"] = None
    config["config"]["WorkingDir"] = "/var/task"
    config["rootfs"]["diff_ids"] = list(base_config["rootfs"]["diff_ids"]) + [_digest(tar_bytes)]
    config["history"] = list(base_config.get("history", [])) + [
        {"created": "1970-01-01T00:00:00Z", "created_by": "sim2real stdlib layer"}
    ]
    config.pop("created", None)
    return _put_image(ecr, repo, repo_uri, config, layers)


# The local docker daemon pulls AWS's Lambda base image (public.ecr.aws/lambda/provided:al2023)
# itself; its blobs and every ECR, IAM and Lambda call go to the target.
@tags(
    "axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
)
def run(ctx) -> None:
    """Deploy a function from a container image (ImageUri) and invoke it.

    The check builds its own image: the public provided:al2023 base plus a bash bootstrap that
    echoes each event, pushed through the ECR API into a private repository it creates.
    """
    lam = ctx.client("lambda")
    ecr = ctx.client("ecr")
    repo, repo_uri = _create_repo(ctx, ecr)
    image_uri = _runnable_image(ctx, ecr, repo, repo_uri)
    fn_name = ctx.unique_name("sim2real-behav-fn-")
    _create_function(
        lam,
        FunctionName=fn_name,
        PackageType="Image",
        Role=_role_arn(ctx),
        Code={"ImageUri": image_uri},
        Timeout=30,
        MemorySize=256,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=fn_name: _cleanup_fn(ctx, lam, n))
    _wait_active(lam, fn_name, timeout_s=120)
    resp = _invoke_sync(lam, fn_name, {"source": "container-test"})
    assert resp is not None, "Container function returned no response"
    assert resp.get("source") == "container-test", (
        f"Expected source='container-test' in response, got: {resp!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
