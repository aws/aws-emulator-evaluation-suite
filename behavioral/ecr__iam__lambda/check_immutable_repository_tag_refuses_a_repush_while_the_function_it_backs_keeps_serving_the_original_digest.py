"""immutable-repository-tag-refuses-a-repush-while-the-function-it-backs-keeps-serving-the-original-digest."""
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

CHECK = "immutable-repository-tag-refuses-a-repush-while-the-function-it-backs-keeps-serving-the-original-digest"
GROUP = "container-image"
SERVICES = ["ecr", "iam", "lambda"]

_MANIFEST_MEDIA = "application/vnd.docker.distribution.manifest.v2+json"
_CONFIG_MEDIA = "application/vnd.docker.container.image.v1+json"
_LAYER_MEDIA = "application/vnd.docker.image.rootfs.diff.tar.gzip"
_PUBLIC_REPO = "lambda/provided"
#: The multi-arch index of public.ecr.aws/lambda/provided:al2023, pinned by digest.
_PUBLIC_INDEX = "sha256:050c8384ca785c7507c6770ead47d311595fb03111049b4b044e01b1d5e9700f"
# A minimal Runtime Interface Client in bash, run as the image ENTRYPOINT: it answers each
# invocation with a JSON body naming the marker baked into its own layer, so what comes back can
# only have been read from the rootfs this check pushed.
_BOOTSTRAP = r"""#!/usr/bin/bash
set -uo pipefail
API="http://${AWS_LAMBDA_RUNTIME_API}/2018-06-01/runtime"
while true; do
  curl -sS -D /tmp/hdr -o /tmp/evt "$API/invocation/next"
  RID=$(tr -d '\r' < /tmp/hdr | awk 'tolower($1)=="lambda-runtime-aws-request-id:"{print $2}')
  printf '{"marker":"%s"}' "$(cat /var/task/MARKER)" > /tmp/resp
  curl -sS -X POST --data-binary @/tmp/resp "$API/invocation/$RID/response" >/dev/null
done
"""


def _error_code(fn):
    """The Error.Code of the ClientError fn() raises. An unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected a ClientError, but the call succeeded: {result!r}")


def expect_error(fn, code, message):
    """Assert fn() raises a ClientError whose (Code, Message) is exactly (code, message)."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {code}, but the call succeeded: {result!r}")


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _layer_tar(marker: str):
    """A gzip(tar) rootfs layer carrying the bash bootstrap and the MARKER file it reads;
    byte-reproducible (mtime pinned to 0). Returns (gzip bytes, uncompressed tar bytes)."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for name, payload, mode in (
            ("./var/task/bootstrap", _BOOTSTRAP.encode(), 0o755),
            ("./var/task/MARKER", marker.encode(), 0o644),
        ):
            info = tarfile.TarInfo(name=name)
            info.size = len(payload)
            info.mtime = 0
            info.mode = mode
            tar.addfile(info, io.BytesIO(payload))
    tar_bytes = raw.getvalue()
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        gz.write(tar_bytes)
    return buf.getvalue(), tar_bytes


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


def _public_bootstrap_base(ctx):
    """The linux/amd64 config and layers of the pinned public.ecr.aws/lambda/provided:al2023
    index, from the local docker daemon. Its first layer carries the bash, curl, tr and awk that
    _BOOTSTRAP runs with."""
    body, blobs = _public_base_image(ctx, f"public.ecr.aws/{_PUBLIC_REPO}@{_PUBLIC_INDEX}")
    manifest = json.loads(body)
    layers = [(desc["mediaType"], blobs[desc["digest"]]) for desc in manifest["layers"]]
    return json.loads(blobs[manifest["config"]["digest"]]), layers, _digest(body)


_PART_BYTES = 16 * 1024 * 1024


def _push_blob(ecr, repo, data):
    """One blob through the ECR data plane (InitiateLayerUpload/UploadLayerPart in <=16 MiB
    parts/CompleteLayerUpload); returns its digest. A blob this check already
    pushed to repo under a different tag (the marker layer and config a refused re-push already
    uploaded before PutImage ran) is skipped: CompleteLayerUpload refuses a digest the repository
    already holds."""
    digest = _digest(data)
    available = ecr.batch_check_layer_availability(
        repositoryName=repo, layerDigests=[digest]
    )["layers"]
    if any(l["layerDigest"] == digest and l["layerAvailability"] == "AVAILABLE" for l in available):
        return digest
    upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    for first in range(0, len(data), _PART_BYTES):
        part = data[first:first + _PART_BYTES]
        ecr.upload_layer_part(
            repositoryName=repo, uploadId=upload_id, partFirstByte=first,
            partLastByte=first + len(part) - 1, layerPartBlob=part,
        )
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload_id, layerDigests=[digest])
    return digest


def _push_image(ecr, repo, base_config, base_layers, tag, marker):
    """Push base_layers plus one new layer carrying marker, and PutImage the composed manifest
    under tag. Returns the manifest digest ECR minted."""
    pushed_layers = [(media, len(blob), _push_blob(ecr, repo, blob)) for media, blob in base_layers]
    gz, tar_bytes = _layer_tar(marker)
    pushed_layers.append((_LAYER_MEDIA, len(gz), _push_blob(ecr, repo, gz)))

    config = json.loads(json.dumps(base_config))
    config["config"]["Entrypoint"] = ["/var/task/bootstrap"]
    config["config"]["Cmd"] = None
    config["config"]["WorkingDir"] = "/var/task"
    config["rootfs"]["diff_ids"] = list(base_config["rootfs"]["diff_ids"]) + [_digest(tar_bytes)]
    config["history"] = list(base_config.get("history", [])) + [
        {"created": "1970-01-01T00:00:00Z", "created_by": "sim2real one-file layer"}
    ]
    config.pop("created", None)
    config_bytes = json.dumps(config, separators=(",", ":")).encode()
    config_digest = _push_blob(ecr, repo, config_bytes)

    manifest = {
        "schemaVersion": 2,
        "mediaType": _MANIFEST_MEDIA,
        "config": {"mediaType": _CONFIG_MEDIA, "size": len(config_bytes), "digest": config_digest},
        "layers": [{"mediaType": m, "size": s, "digest": d} for m, s, d in pushed_layers],
    }
    manifest_bytes = json.dumps(manifest, separators=(",", ":")).encode()
    put = ecr.put_image(
        repositoryName=repo, imageManifest=manifest_bytes.decode(),
        imageManifestMediaType=_MANIFEST_MEDIA, imageTag=tag,
    )
    digest = put["image"]["imageId"]["imageDigest"]
    assert digest == _digest(manifest_bytes), (
        f"PutImage minted {digest!r}, which is not the content hash of the manifest it was given"
    )
    return digest


def _create_repo(ctx, ecr):
    """A fresh IMMUTABLE repository; returns (name, repositoryUri as CreateRepository reported it)."""
    name = ctx.unique_name("sim2real-behav-img-")
    created = ecr.create_repository(
        repositoryName=name, imageTagMutability="IMMUTABLE",
        tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_repo_verified(ecr, name))
    return name, created["repository"]["repositoryUri"]


def _delete_repo_verified(ecr, name, timeout_s=90):
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            ecr.describe_repositories(repositoryNames=[name])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RepositoryNotFoundException":
                return
            raise
        time.sleep(1.0)
    raise AssertionError(f"repository {name!r} still present {timeout_s}s after force delete")


_TRUST_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _execution_role(ctx):
    """A bare execution role with no attached policy: it grants Lambda nothing beyond assuming
    it, so the function creates no log group for this check to have to reap."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-role-")
    role = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST_POLICY),
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(lambda: _unless_gone(lambda: iam.delete_role(RoleName=name)))
    return role["Arn"]


def _unless_gone(call):
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_function(lam, timeout_s=90, **kwargs):
    """CreateFunction, retrying only the refusal a just-created role produces until IAM
    propagates it; bounded, and it raises naming the last refusal on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            last = exc.response["Error"]
            if last["Code"] == "InvalidParameterValueException" and (
                "cannot be assumed" in last.get("Message", "")
            ):
                time.sleep(3.0)
                continue
            raise
    raise AssertionError(f"CreateFunction never got past IAM propagation of the new role: {last!r}")


def _delete_function_verified(lam, name, timeout_s=90):
    """DeleteFunction, then wait until GetFunction reports it absent."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"function {name!r} still present {timeout_s}s after DeleteFunction")


def _resolved(lam, fn):
    return lam.get_function(FunctionName=fn)["Code"]["ResolvedImageUri"]


def _wait_active(lam, fn, timeout_s=240):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = lam.get_function_configuration(FunctionName=fn)
        if last["State"] == "Failed":
            raise AssertionError(
                f"{fn} reached State=Failed: {last.get('StateReasonCode')!r} "
                f"{last.get('StateReason')!r}"
            )
        if last["State"] == "Active":
            return last
        time.sleep(2.0)
    raise AssertionError(f"{fn} never left State={last and last.get('State')!r} in {timeout_s}s")


def _wait_updated(lam, fn, timeout_s=240):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = lam.get_function_configuration(FunctionName=fn)
        if last.get("LastUpdateStatus") != "InProgress" and last["State"] != "Pending":
            assert last.get("LastUpdateStatus") == "Successful", (
                f"{fn} LastUpdateStatus={last.get('LastUpdateStatus')!r} "
                f"{last.get('LastUpdateStatusReason')!r}"
            )
            assert last["State"] == "Active", (
                f"{fn} State={last['State']!r} {last.get('StateReason')!r} after an update"
            )
            return last
        time.sleep(2.0)
    raise AssertionError(f"{fn} update never settled in {timeout_s}s: {last!r}")


def _invoke_marker(lam, fn):
    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    raw = resp["Payload"].read()
    assert "FunctionError" not in resp, (
        f"{fn}: FunctionError={resp.get('FunctionError')!r} payload={raw[:400]!r}"
    )
    assert resp["StatusCode"] == 200, f"{fn}: StatusCode {resp['StatusCode']!r}: {raw[:200]!r}"
    return json.loads(raw)["marker"]


# The local docker daemon pulls AWS's Lambda base image (public.ecr.aws/lambda/provided:al2023)
# itself; its blobs and every ECR, IAM and Lambda call go to the target.
@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """In an IMMUTABLE repository, re-pushing a function's tag refuses
    ImageTagAlreadyExistsException and its exact message, while the function keeps serving the
    original digest; a new tag succeeds, and UpdateFunctionCode onto it serves the new output."""
    ecr = ctx.client("ecr")
    lam = ctx.client("lambda")
    m1 = ctx.unique_name("sim2real-marker-")
    m2 = ctx.unique_name("sim2real-marker-")
    assert m1 != m2, "the two markers collided, which would make the invoke assertions vacuous"

    base_config, base_layers, _base_manifest_digest = _public_bootstrap_base(ctx)
    repo, registry_uri = _create_repo(ctx, ecr)
    assert registry_uri.endswith(f"/{repo}"), (
        f"CreateRepository reported repositoryUri {registry_uri!r}, which does not name {repo!r}"
    )
    d1 = _push_image(ecr, repo, base_config, base_layers, "v1", m1)

    fn = ctx.unique_name("sim2real-behav-fn-")
    _create_function(
        lam, FunctionName=fn, PackageType="Image", Role=_execution_role(ctx),
        Code={"ImageUri": f"{registry_uri}:v1"}, Architectures=["x86_64"],
        Timeout=20, MemorySize=128, Tags={"sim2real-check": CHECK},
    )
    ctx.on_cleanup(lambda: _delete_function_verified(lam, fn))
    _wait_active(lam, fn)
    resolved = _resolved(lam, fn)
    assert resolved == f"{registry_uri}@{d1}", (
        f"ResolvedImageUri is {resolved!r}, expected {registry_uri + '@' + d1!r}"
    )
    assert _invoke_marker(lam, fn) == m1, "the first invoke did not return the v1 marker"

    # fixed-wait: paces resource churn, keeping the function on its first image for a while before
    # the repository is touched again; the assertions below do not depend on this duration.
    time.sleep(60.0)

    # Break exactly one thing: re-push a materially different image under the same tag v1.
    _TAG_EXISTS = (
        "ImageTagAlreadyExistsException",
        f"The image tag 'v1' already exists in the '{repo}' repository and cannot be "
        f"overwritten because the tag is immutable.",
    )
    expect_error(
        lambda: _push_image(ecr, repo, base_config, base_layers, "v1", m2), *_TAG_EXISTS
    )

    # Effect absent: the refused manifest never landed, and the tag never moved.
    still = ecr.describe_images(
        repositoryName=repo, imageIds=[{"imageTag": "v1"}]
    )["imageDetails"][0]
    assert still["imageDigest"] == d1, (
        f"tag 'v1' in the IMMUTABLE repository moved to {still['imageDigest']!r} after a refused "
        f"push, expected it to stay on {d1!r}"
    )
    resolved = _resolved(lam, fn)
    assert resolved == f"{registry_uri}@{d1}", (
        f"the function's ResolvedImageUri changed to {resolved!r} after a push that the API refused"
    )
    assert _invoke_marker(lam, fn) == m1, (
        "the invoke after the refused push stopped returning the original marker"
    )

    # Positive control: a NEW tag in the same IMMUTABLE repository accepts the very image the
    # repush of 'v1' was refused.
    d2 = _push_image(ecr, repo, base_config, base_layers, "v2", m2)
    assert d2 != d1, "the v1 and v2 pushes produced the same manifest digest"
    pushed_v2 = ecr.describe_images(
        repositoryName=repo, imageIds=[{"imageTag": "v2"}]
    )["imageDetails"][0]
    assert pushed_v2["imageDigest"] == d2, (
        f"tag 'v2' resolved to {pushed_v2['imageDigest']!r}, expected the image just pushed "
        f"{d2!r}"
    )

    lam.update_function_code(FunctionName=fn, ImageUri=f"{registry_uri}:v2")
    _wait_updated(lam, fn)
    resolved = _resolved(lam, fn)
    assert resolved == f"{registry_uri}@{d2}", (
        f"after UpdateFunctionCode to tag 'v2' the function resolved {resolved!r}, expected "
        f"{registry_uri + '@' + d2!r}"
    )
    assert _invoke_marker(lam, fn) == m2, (
        "the invoke after UpdateFunctionCode to tag 'v2' did not return the new marker"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
