"""arm64-base-image-function-runs-aarch64-and-x86-64-declaration-fails-at-invoke."""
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

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "arm64-base-image-function-runs-aarch64-and-x86-64-declaration-fails-at-invoke"
GROUP = "container-image"
SERVICES = ["ecr", "iam", "lambda", "logs", "sts"]

# AWS's own Lambda base image for Python 3.13: the local docker daemon pulls the child of the
# pinned multi-arch index for one platform and saves it, so every byte assembled from is pinned.
_BASE_REPO = "lambda/python"
_BASE_INDEX = "sha256:56f309719d88b680ecd398f13358f57a2fd43f1a932ed8ade39ab24664f38589"
_MANIFEST_V2 = "application/vnd.docker.distribution.manifest.v2+json"
_CONFIG_MEDIA = "application/vnd.docker.container.image.v1+json"
_LAYER_MEDIA = "application/vnd.docker.image.rootfs.diff.tar.gzip"

# The only thing added on top of the base image: one file, no RUN step, no pip/npm/dnf.
_HANDLER_SRC = (
    "import platform\n\n\n"
    "def handler(event, context):\n"
    "    return {\"machine\": platform.machine(), \"echo\": event.get(\"probe\")}\n"
)

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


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


def _pull_platform_image(ctx, arch: str):
    """The {arch} child of the public base, pulled from its pinned index by the local docker daemon.

    Returns (the saved image's manifest digest, config_dict, [(media_type, blob_bytes), ...]).
    """
    body, blobs = _public_base_image(ctx, f"public.ecr.aws/{_BASE_REPO}@{_BASE_INDEX}", f"linux/{arch}")
    manifest = json.loads(body)
    layers = [(desc["mediaType"], blobs[desc["digest"]]) for desc in manifest["layers"]]
    return _digest(body), json.loads(blobs[manifest["config"]["digest"]]), layers


def _handler_layer():
    """One gzip(tar) layer carrying only /var/task/handler.py. Returns (gzip_bytes, tar_bytes)."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        data = _HANDLER_SRC.encode()
        info = tarfile.TarInfo(name="var/task/handler.py")
        info.size = len(data)
        info.mtime = 0
        info.mode = 0o644
        tar.addfile(info, io.BytesIO(data))
    tar_bytes = raw.getvalue()
    return gzip.compress(tar_bytes, mtime=0), tar_bytes


_MAX_PART_BYTES = 20 * 1024 * 1024  # UploadLayerPart's own ceiling on layerPartBlob


def _upload_blob(ecr, repo: str, data: bytes) -> str:
    """Push one blob (a layer or a config) through the layer-upload API, in <=20MB parts;
    returns its digest."""
    assert data, "a blob to push must be non-empty"
    digest = _digest(data)
    upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    offset = 0
    while offset < len(data):
        chunk = data[offset:offset + _MAX_PART_BYTES]
        ecr.upload_layer_part(
            repositoryName=repo, uploadId=upload_id, partFirstByte=offset,
            partLastByte=offset + len(chunk) - 1, layerPartBlob=chunk,
        )
        offset += len(chunk)
    try:
        ecr.complete_layer_upload(repositoryName=repo, uploadId=upload_id, layerDigests=[digest])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LayerAlreadyExistsException":
            raise
    return digest


def _assemble_and_push(ctx, ecr, repo: str, arch: str, tag: str):
    """Pull AWS's {arch} Python base, add the handler layer, point Cmd at it, push ONE
    single-platform image under *tag*. Returns (base_pinned_digest, pushed_image_digest)."""
    base_pinned, cfg, base_layers = _pull_platform_image(ctx, arch)
    assert cfg["architecture"] == arch, (
        f"the pulled base image config declares architecture {cfg['architecture']!r}, not {arch!r}"
    )
    layer_gz, layer_raw = _handler_layer()

    cfg = json.loads(json.dumps(cfg))
    cfg["config"]["Cmd"] = ["handler.handler"]
    cfg["rootfs"]["diff_ids"] = list(cfg["rootfs"]["diff_ids"]) + [_digest(layer_raw)]
    cfg["history"] = list(cfg.get("history", [])) + [
        {"created": "1970-01-01T00:00:00Z", "created_by": "sim2real handler layer"}
    ]
    cfg.pop("created", None)
    cfg_bytes = json.dumps(cfg, separators=(",", ":")).encode()

    layer_descs = []
    for media, blob in base_layers:
        _upload_blob(ecr, repo, blob)
        layer_descs.append({"mediaType": media, "size": len(blob), "digest": _digest(blob)})
    _upload_blob(ecr, repo, layer_gz)
    layer_descs.append(
        {"mediaType": _LAYER_MEDIA, "size": len(layer_gz), "digest": _digest(layer_gz)}
    )
    cfg_digest = _upload_blob(ecr, repo, cfg_bytes)

    manifest = {
        "schemaVersion": 2,
        "mediaType": _MANIFEST_V2,
        "config": {"mediaType": _CONFIG_MEDIA, "size": len(cfg_bytes), "digest": cfg_digest},
        "layers": layer_descs,
    }
    pushed_digest = ecr.put_image(
        repositoryName=repo, imageManifest=json.dumps(manifest),
        imageManifestMediaType=_MANIFEST_V2, imageTag=tag,
    )["image"]["imageId"]["imageDigest"]
    return base_pinned, pushed_digest


def _create_repo(ctx, ecr) -> tuple[str, str, str]:
    """A fresh repository; returns (name, repositoryUri, registryId) as CreateRepository
    reported them."""
    repo = ctx.unique_name("sim2real-xsvc-arm64img-")[:60]
    created = ecr.create_repository(
        repositoryName=repo,
        imageScanningConfiguration={"scanOnPush": False},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_repo(ecr, repo))
    return repo, created["repository"]["repositoryUri"], created["repository"]["registryId"]


def _delete_repo(ecr, repo: str, timeout_s: float = 90.0) -> None:
    try:
        ecr.delete_repository(repositoryName=repo, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            ecr.describe_repositories(repositoryNames=[repo])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RepositoryNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"repository {repo} still present {timeout_s}s after force delete")


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-arm64img-role-")[:64]
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _unless_gone(lambda: iam.delete_role(RoleName=name)))
    iam.attach_role_policy(RoleName=name, PolicyArn=_EXEC_POLICY)
    ctx.on_cleanup(
        lambda: _unless_gone(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_EXEC_POLICY))
    )
    return arn


def _unless_gone(call) -> None:
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_function(lam, **kwargs):
    """CreateFunction, retried only while a freshly created execution role is not yet assumable."""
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


def _wait_active(lam, fn: str, timeout_s: float = 240.0) -> dict:
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = lam.get_function_configuration(FunctionName=fn)
        if last["State"] == "Failed":
            raise AssertionError(f"{fn} entered State=Failed: {last.get('StateReason')!r}")
        if last["State"] == "Active":
            return last
        time.sleep(2.0)
    raise AssertionError(f"{fn} did not reach Active within {timeout_s}s; last={last!r}")


def _delete_function_and_wait(lam, fn: str, timeout_s: float = 120.0) -> None:
    try:
        lam.delete_function(FunctionName=fn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            lam.get_function_configuration(FunctionName=fn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"{fn} still present {timeout_s}s after DeleteFunction")


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 150.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent: a flush
    buffered by an invocation can recreate it after DeleteFunction already returned."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _invoke(lam, fn: str, payload: dict):
    resp = lam.invoke(FunctionName=fn, InvocationType="RequestResponse",
                      Payload=json.dumps(payload).encode())
    body = resp["Payload"].read()
    return resp.get("FunctionError"), body


# The local docker daemon pulls AWS's arm64 Lambda base image (public.ecr.aws/lambda/python)
# itself; its blobs and every ECR, IAM, Lambda and CloudWatch Logs call go to the target.
@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An arm64 image built from AWS's own arm64 Python base image reports Architectures=['arm64']
    and the pushed digest, and its handler reports platform.machine() == 'aarch64'; the SAME
    image declared Architectures=['x86_64'] is accepted and fails at invoke.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/images-create.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/foundation-arch.html
    """
    ecr = ctx.client("ecr")
    lam = ctx.client(
        "lambda", config=Config(read_timeout=120, retries={"mode": "standard", "max_attempts": 5})
    )
    logs = ctx.client("logs")
    account = ctx.client("sts").get_caller_identity()["Account"]

    repo, repo_uri, registry_id = _create_repo(ctx, ecr)
    assert registry_id == account, (
        f"CreateRepository reported registryId {registry_id!r}, not the caller's account {account!r}"
    )
    assert repo_uri.endswith(f"/{repo}"), (
        f"CreateRepository reported repositoryUri {repo_uri!r}, which does not name {repo!r}"
    )
    base_pinned, image_digest = _assemble_and_push(ctx, ecr, repo, "arm64", "arm64v1")
    assert base_pinned.startswith("sha256:"), (
        f"the base image's pinned digest was {base_pinned!r}, not a sha256 digest"
    )
    image_uri = f"{repo_uri}:arm64v1"
    role_arn = _execution_role(ctx)

    # ---- the control: Architectures=['arm64'] against an arm64 image, built and invoked once ----
    fn_arm = ctx.unique_name("sim2real-xsvc-arm64img-fn-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_arm}"))
    _create_function(
        lam, FunctionName=fn_arm, PackageType="Image", Code={"ImageUri": image_uri},
        Role=role_arn, Timeout=30, MemorySize=128, Architectures=["arm64"],
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _delete_function_and_wait(lam, fn_arm))
    cfg_arm = _wait_active(lam, fn_arm)
    assert cfg_arm["Architectures"] == ["arm64"], (
        f"GetFunctionConfiguration reported Architectures={cfg_arm.get('Architectures')!r} for a "
        f"function created with Architectures=['arm64']"
    )
    resolved_arm = lam.get_function(FunctionName=fn_arm)["Code"]["ResolvedImageUri"]
    expected_resolved = f"{repo_uri}@{image_digest}"
    assert resolved_arm == expected_resolved, (
        f"GetFunction's ResolvedImageUri was {resolved_arm!r}, expected {expected_resolved!r} — "
        f"the digest PutImage returned for the pushed arm64 manifest"
    )

    err_arm, body_arm = _invoke(lam, fn_arm, {"probe": CHECK})
    assert err_arm is None, (
        f"invoking the arm64 function reported FunctionError={err_arm!r}: {body_arm[:300]!r}"
    )
    out_arm = json.loads(body_arm)
    assert out_arm["machine"] == "aarch64", (
        f"the arm64 function's handler reported platform.machine() == {out_arm.get('machine')!r}, "
        f"not 'aarch64'"
    )
    assert out_arm["echo"] == CHECK, (
        f"the handler echoed {out_arm.get('echo')!r}, not the probe value it was sent"
    )

    # ---- break exactly one thing: declare the SAME arm64-only image as Architectures=['x86_64'] ----
    fn_x86 = ctx.unique_name("sim2real-xsvc-arm64img-fnx-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_x86}"))
    _create_function(
        lam, FunctionName=fn_x86, PackageType="Image", Code={"ImageUri": image_uri},
        Role=role_arn, Timeout=30, MemorySize=128, Architectures=["x86_64"],
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _delete_function_and_wait(lam, fn_x86))
    cfg_x86 = _wait_active(lam, fn_x86)
    assert cfg_x86["Architectures"] == ["x86_64"], (
        f"GetFunctionConfiguration reported Architectures={cfg_x86.get('Architectures')!r} for a "
        f"function created with Architectures=['x86_64'] against the SAME arm64-only image"
    )
    resolved_x86 = lam.get_function(FunctionName=fn_x86)["Code"]["ResolvedImageUri"]
    assert resolved_x86 == resolved_arm, (
        f"the x86_64 function resolved {resolved_x86!r}, not the SAME image the arm64 function "
        f"resolved ({resolved_arm!r}) — this check is only meaningful against one unchanged image"
    )

    err_x86, body_x86 = _invoke(lam, fn_x86, {"probe": CHECK})
    assert err_x86 == "Unhandled", (
        f"invoking Architectures=['x86_64'] against an arm64-only image reported "
        f"FunctionError={err_x86!r}: {body_x86[:300]!r}"
    )
    out_x86 = json.loads(body_x86)
    assert out_x86["errorType"] == "Runtime.InvalidEntrypoint", (
        f"the architecture mismatch reported errorType {out_x86.get('errorType')!r}, expected "
        f"'Runtime.InvalidEntrypoint'"
    )
    assert "machine" not in out_x86 and "echo" not in out_x86, (
        f"the mismatched function's handler ran and answered {out_x86!r}; an x86_64 process "
        f"cannot have executed the arm64 image's interpreter"
    )
    state_x86 = lam.get_function_configuration(FunctionName=fn_x86)["State"]
    assert state_x86 == "Active", (
        f"{fn_x86} is in State={state_x86!r}, expected 'Active' — an unusable architecture "
        f"combination is still a validly created function"
    )

    # ---- the control is unaffected by the mismatched sibling that shares its image ----
    err_arm2, body_arm2 = _invoke(lam, fn_arm, {"probe": CHECK})
    assert err_arm2 is None, (
        f"the arm64 function regressed after the mismatch leg: FunctionError={err_arm2!r} "
        f"{body_arm2[:300]!r}"
    )
    out_arm2 = json.loads(body_arm2)
    assert out_arm2["machine"] == "aarch64", (
        f"the arm64 function's handler reported {out_arm2.get('machine')!r} after the mismatch leg"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
