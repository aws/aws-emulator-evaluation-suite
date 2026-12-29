"""lambda-rejects-an-oci-image-index-and-runs-its-platform-child."""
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
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

# ===== helpers =====

_PUBLIC_REPO = "lambda/provided"
_PUBLIC_TAG = "al2023"
_MANIFEST_V2 = "application/vnd.docker.distribution.manifest.v2+json"
_MANIFEST_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"
_LAYER_MEDIA = "application/vnd.docker.image.rootfs.diff.tar.gzip"
_CONFIG_MEDIA = "application/vnd.docker.container.image.v1+json"
_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_BASIC_EXEC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _client_error(fn):
    try:
        result = fn()
    except ClientError as exc:
        return exc.response.get("Error", {})
    raise AssertionError(f"real AWS refuses this call, but it SUCCEEDED and returned {result!r}")


_SUCCEEDED = object()


def _error_code(fn):
    """Teardown probes only: the error code, or the _SUCCEEDED sentinel (which no error code can
    equal) when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code")
    return _SUCCEEDED


def _sha256_digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _gzip_tar(entries):
    """A real rootfs layer as gzip(tar), stdlib only, byte-reproducible (mtime=0 at BOTH levels)."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for path, payload, mode in entries:
            info = tarfile.TarInfo(name=path)
            info.size = len(payload)
            info.mtime = 0
            info.mode = mode
            tar.addfile(info, io.BytesIO(payload))
    uncompressed = raw.getvalue()
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        gz.write(uncompressed)
    return buf.getvalue(), uncompressed


def _blob_present(proxy, repo_name, basic_token, digest):
    req = urllib.request.Request(
        f"{proxy}/v2/{repo_name}/blobs/{digest}",
        headers={"Authorization": f"Basic {basic_token}"},
        method="HEAD",
    )
    try:
        urllib.request.urlopen(req, timeout=60)
        return True
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return False
        raise


def _push_blob(ctx, proxy, repo_name, basic_token, digest, data):
    """Monolithic registry-v2 POST-then-PUT, which has no part-size ceiling at all."""
    post = urllib.request.Request(
        f"{proxy}/v2/{repo_name}/blobs/uploads/",
        headers={"Authorization": f"Basic {basic_token}"},
        method="POST",
    )
    location = urllib.request.urlopen(post, timeout=60).headers.get("Location")
    location = proxy + location if location.startswith("/") else ctx.endpoint_url(location)
    sep = "&" if "?" in location else "?"
    put = urllib.request.Request(
        f"{location}{sep}digest={digest}",
        data=data,
        headers={
            "Authorization": f"Basic {basic_token}",
            "Content-Type": "application/octet-stream",
        },
        method="PUT",
    )
    urllib.request.urlopen(put, timeout=600)


def _put_manifest(proxy, repo_name, basic_token, ref, body, media_type):
    req = urllib.request.Request(
        f"{proxy}/v2/{repo_name}/manifests/{ref}",
        data=body,
        headers={"Authorization": f"Basic {basic_token}", "Content-Type": media_type},
        method="PUT",
    )
    resp = urllib.request.urlopen(req, timeout=120)
    assert resp.status == 201, (
        f"the registry answered {resp.status!r} to a manifest PUT at ref {ref!r}"
    )
    return dict(resp.headers)


def _public_base_image(ctx, image: str, platform: str = "linux/amd64") -> tuple[bytes, dict[str, bytes]]:
    """A public base image as an image manifest and its blobs. The local docker daemon pulls and
    saves the image; each layer is gzip-compressed (mtime 0), so the config's diff ids hold."""
    require_tools("docker")
    env = ctx.subprocess_env()
    # side-channel: the docker daemon pulls the public base image whose programs the check runs
    pull = ["docker", "pull", "--quiet", "--platform", platform, image]
    # A tag holds one platform in the daemon's store, so a concurrent pull of another platform can
    # replace it between pull and save: save again until the saved config is the asked-for one.
    for _ in range(5):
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
        if json.loads(config).get("architecture") == platform.split("/")[1]:
            break
    else:
        raise RuntimeError(f"docker kept saving {image} for another platform than {platform}")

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


def _fetch_public_base(ctx, arch="amd64"):
    """The layers + config of public.ecr.aws/lambda/provided:al2023 for one architecture, from the
    local docker daemon. Its first layer carries /usr/bin/bash, /usr/bin/sh and /usr/bin/curl,
    which is what makes a shell-only Runtime Interface Client possible with no compiler."""
    body, blobs = _public_base_image(ctx, f"public.ecr.aws/{_PUBLIC_REPO}:{_PUBLIC_TAG}", f"linux/{arch}")
    manifest = json.loads(body)
    layers = [(desc, blobs[desc["digest"]]) for desc in manifest["layers"]]
    return json.loads(blobs[manifest["config"]["digest"]]), layers


def _wait_active(lam, fn, timeout_s=300):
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
        time.sleep(3.0)
    raise AssertionError(f"{fn} never left State={last and last.get('State')!r} in {timeout_s}s")


def _ensure_exec_role(ctx):
    """Create-or-adopt: works on an account that has nothing and on a re-run that already has the
    role. Returns the role ARN."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-ecr-lambda-idx-")[:64]
    try:
        arn = iam.create_role(
            RoleName=name,
            AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
            Path="/sim2real/",
            Tags=[
                {"Key": "sim2real", "Value": "ecr-lambda-image-index"},
                {"Key": "sim2real:managed", "Value": "true"},
            ],
        )["Role"]["Arn"]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "EntityAlreadyExists":
            raise
        arn = iam.get_role(RoleName=name)["Role"]["Arn"]

    def _teardown():
        settled = (_SUCCEEDED, "NoSuchEntity")
        code = _error_code(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_EXEC)
        )
        if code not in settled:
            raise RuntimeError(f"could not detach {_BASIC_EXEC} from role {name}: {code!r}")
        code = _error_code(lambda: iam.delete_role(RoleName=name))
        if code not in settled:
            raise AssertionError(f"could not delete role {name}: {code!r}")

    ctx.on_cleanup(_teardown)
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_EXEC)
    return arn


def _create_function_with_retry(lam, *, name, image_uri, role_arn, timeout_s=180):
    """CreateFunction, retrying ONLY the IAM-propagation refusal that a freshly created role
    produces. Bounded, with a deadline, and it RAISES on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            return lam.create_function(
                FunctionName=name,
                PackageType="Image",
                Code={"ImageUri": image_uri},
                Role=role_arn,
                Timeout=30,
                MemorySize=512,
                Architectures=["x86_64"],
                Tags={"sim2real": "ecr-lambda-image-index"},
            )
        except ClientError as exc:
            error = exc.response.get("Error", {})
            last = error
            message = error.get("Message", "")
            if error.get("Code") == "InvalidParameterValueException" and (
                "cannot be assumed" in message or "Function's execution role" in message
            ):
                time.sleep(5.0)
                continue
            raise
    raise AssertionError(
        f"CreateFunction({name}) never got past the execution role's IAM propagation within "
        f"{timeout_s}s; last error {last!r}"
    )


def _cleanup_function(ctx, lam, name):
    fn_code = _error_code(lambda: lam.delete_function(FunctionName=name))
    # /aws/lambda/<fn> is created by the SERVICE seconds AFTER the first invoke, so a bare delete
    # races the group into existence and loses.
    logs = ctx.client("logs")
    group = f"/aws/lambda/{name}"
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            break
        time.sleep(2.0)
    code = _error_code(lambda: logs.delete_log_group(logGroupName=group))
    if fn_code not in (_SUCCEEDED, "ResourceNotFoundException"):
        raise RuntimeError(f"could not delete function {name}: {fn_code!r}")
    if code not in (_SUCCEEDED, "ResourceNotFoundException"):
        raise RuntimeError(f"could not delete log group {group}: {code!r}")


def _delete_repo_verified(ecr, name, timeout_s=90):
    code = _error_code(lambda: ecr.delete_repository(repositoryName=name, force=True))
    if code == "RepositoryNotFoundException":
        return
    if code is not _SUCCEEDED:
        print(f"LEAK: delete_repository({name}, force=True) failed with {code!r}")
        raise AssertionError(f"could not delete repository {name}: {code!r}")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if _error_code(
            lambda: ecr.describe_repositories(repositoryNames=[name])
        ) == "RepositoryNotFoundException":
            return
        time.sleep(2.0)
    print(f"LEAK: repository {name} still present {timeout_s}s after force delete")
    raise AssertionError(f"repository {name} still present {timeout_s}s after force delete")


# The Runtime Interface Client, in bash, using the base image's own /usr/bin/curl. It is the
# ENTRYPOINT of the image, so what answers an Invoke is a foreign process launched inside the rootfs.
_BOOTSTRAP = r'''#!/usr/bin/bash
set -uo pipefail
API="http://${AWS_LAMBDA_RUNTIME_API}/2018-06-01/runtime"
while true; do
  EVT=$(curl -sS -D /tmp/hdr -X GET "$API/invocation/next")
  RID=$(tr -d '\r' < /tmp/hdr | awk 'tolower($1)=="lambda-runtime-aws-request-id:"{print $2}')
  printf '{"marker":"%s","machine":"%s","rid":"%s","event":%s}' \
      "$(cat /var/task/MARKER)" "$(uname -m)" "$RID" "${EVT:-null}" > /tmp/resp
  curl -sS -X POST -d @/tmp/resp "$API/invocation/$RID/response" >/dev/null
done
'''

# ===== end helpers =====

CHECK = "lambda-rejects-an-oci-image-index-and-runs-its-platform-child"
GROUP = "container-image"
SERVICES = ["ecr", "lambda"]


# The local docker daemon pulls AWS's Lambda base image (public.ecr.aws/lambda/provided:al2023)
# itself; the image's blobs and manifest go to the registry the target publishes, and every ECR,
# IAM and Lambda call goes to the target.
@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """Lambda refuses to create a function from an ECR reference that resolves to an OCI image
    index, by tag or by digest, while the index's amd64 child, addressed by its own digest,
    creates a function that reaches Active and answers an Invoke from its own bootstrap."""
    # No external binary is used: the image is assembled with boto3 plus urllib/tarfile/gzip, so
    # there is nothing to declare through require_tools and nothing to branch on.
    ecr = ctx.client("ecr")
    lam = ctx.client("lambda")
    account = ctx.client("sts").get_caller_identity()["Account"]

    repo_name = ctx.unique_name("sim2real-xsvc-ecr-lambda-idx-")
    ecr.create_repository(
        repositoryName=repo_name,
        tags=[{"Key": "sim2real", "Value": "ecr-lambda-image-index"}],
    )
    ctx.on_cleanup(lambda: _delete_repo_verified(ecr, repo_name))

    auth = ecr.get_authorization_token()["authorizationData"][0]
    basic, published = auth["authorizationToken"], auth["proxyEndpoint"]
    # proxyEndpoint is https://<account>.dkr.ecr.<region>.<domain> on AWS; a client trusting it
    # pushes to the host it names, and the image URIs name that registry.
    problem = ctx.published_url_mismatch(published, labels=(account, "dkr", "ecr", ctx.region))
    assert problem is None, f"GetAuthorizationToken names proxyEndpoint {published!r}: {problem}"
    registry = urlsplit(published).netloc
    proxy = ctx.endpoint_url(published.rstrip("/"))

    marker = ctx.unique_name("sim2real-idx-marker-")
    base_cfg, base_layers = _fetch_public_base(ctx, "amd64")
    layer_gz, layer_raw = _gzip_tar(
        [
            ("./var/task/bootstrap", _BOOTSTRAP.encode(), 0o755),
            ("./var/task/MARKER", marker.encode(), 0o644),
        ]
    )
    for digest, data in [(d["digest"], blob) for d, blob in base_layers] + [
        (_sha256_digest(layer_gz), layer_gz)
    ]:
        _push_blob(ctx, proxy, repo_name, basic, digest, data)

    # Two per-architecture children over the SAME layer set. Only the amd64 one has to run; the
    # arm64 one exists so the index is the realistic two-platform shape buildx produces.
    children = []
    for arch in ("amd64", "arm64"):
        cfg = json.loads(json.dumps(base_cfg))
        cfg["architecture"] = arch
        cfg["config"]["Entrypoint"] = ["/var/task/bootstrap"]
        cfg["config"]["Cmd"] = None
        cfg["config"]["WorkingDir"] = "/var/task"
        cfg["rootfs"]["diff_ids"] = list(base_cfg["rootfs"]["diff_ids"]) + [
            _sha256_digest(layer_raw)
        ]
        cfg["history"] = list(base_cfg.get("history", [])) + [
            {"created": "1970-01-01T00:00:00Z", "created_by": f"sim2real {arch} layer"}
        ]
        cfg.pop("created", None)
        cfg_bytes = json.dumps(cfg, separators=(",", ":")).encode()
        cfg_digest = _sha256_digest(cfg_bytes)
        _push_blob(ctx, proxy, repo_name, basic, cfg_digest, cfg_bytes)
        assert _blob_present(proxy, repo_name, basic, cfg_digest), (
            f"the {arch} config blob {cfg_digest} is not in the repository after its PUT, so the "
            f"manifest that references it cannot be pushed"
        )
        manifest = {
            "schemaVersion": 2,
            "mediaType": _MANIFEST_V2,
            "config": {"mediaType": _CONFIG_MEDIA, "size": len(cfg_bytes), "digest": cfg_digest},
            "layers": [
                {"mediaType": d["mediaType"], "size": d["size"], "digest": d["digest"]}
                for d, _ in base_layers
            ]
            + [{"mediaType": _LAYER_MEDIA, "size": len(layer_gz),
                "digest": _sha256_digest(layer_gz)}],
        }
        man_bytes = json.dumps(manifest, separators=(",", ":")).encode()
        man_digest = _sha256_digest(man_bytes)
        headers = _put_manifest(proxy, repo_name, basic, man_digest, man_bytes, _MANIFEST_V2)
        assert headers.get("Docker-Content-Digest") == man_digest, (
            f"the {arch} child was committed under "
            f"{headers.get('Docker-Content-Digest')!r}, not {man_digest!r}"
        )
        children.append({"arch": arch, "digest": man_digest, "size": len(man_bytes)})

    amd64_digest = next(c["digest"] for c in children if c["arch"] == "amd64")
    index_bytes = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": _MANIFEST_LIST,
            "manifests": [
                {
                    "mediaType": _MANIFEST_V2,
                    "digest": c["digest"],
                    "size": c["size"],
                    "platform": {"architecture": c["arch"], "os": "linux"},
                }
                for c in children
            ],
        },
        separators=(",", ":"),
    ).encode()
    index_digest = _sha256_digest(index_bytes)
    _put_manifest(proxy, repo_name, basic, "multi", index_bytes, _MANIFEST_LIST)

    # ECR's own view, so the Lambda legs below are known to be about an index and a child.
    index_detail = ecr.describe_images(
        repositoryName=repo_name, imageIds=[{"imageTag": "multi"}]
    )["imageDetails"][0]
    assert index_detail["imageDigest"] == index_digest, (
        f"ECR reports digest {index_detail.get('imageDigest')!r} for the index whose bytes hash to "
        f"{index_digest!r}"
    )
    assert index_detail["imageManifestMediaType"] == _MANIFEST_LIST, (
        f"ECR reports the 'multi' tag as {index_detail.get('imageManifestMediaType')!r}; this check "
        f"is only meaningful if the tag really resolves to {_MANIFEST_LIST!r}"
    )
    child_detail = ecr.describe_images(
        repositoryName=repo_name, imageIds=[{"imageDigest": amd64_digest}]
    )["imageDetails"][0]
    assert child_detail["imageManifestMediaType"] == _MANIFEST_V2, (
        f"the amd64 child is reported as {child_detail.get('imageManifestMediaType')!r}, expected "
        f"{_MANIFEST_V2!r}"
    )

    role_arn = _ensure_exec_role(ctx)

    # ---- Beat 1: positive control at the CONSUMER. The platform child runs. ----
    good_name = ctx.unique_name("sim2real-xsvc-fn-child-")[:64]
    ctx.on_cleanup(lambda: _cleanup_function(ctx, lam, good_name))
    _create_function_with_retry(
        lam,
        name=good_name,
        image_uri=f"{registry}/{repo_name}@{amd64_digest}",
        role_arn=role_arn,
    )
    active = _wait_active(lam, good_name)
    assert active["PackageType"] == "Image", (
        f"{good_name} reports PackageType {active.get('PackageType')!r}, expected 'Image'"
    )
    invoked = lam.invoke(FunctionName=good_name, Payload=json.dumps({"probe": marker}).encode())
    assert "FunctionError" not in invoked, (
        f"invoking the platform-child function reported FunctionError "
        f"{invoked.get('FunctionError')!r}; log tail unavailable on this path, StatusCode "
        f"{invoked.get('StatusCode')!r}"
    )
    body = json.loads(invoked["Payload"].read())
    assert body["marker"] == marker, (
        f"the invoke response carried marker {body.get('marker')!r}, expected {marker!r}; the "
        f"bootstrap that answered is not the one this run pushed into the image"
    )
    assert body["event"] == {"probe": marker}, (
        f"the bootstrap echoed event {body.get('event')!r}, expected {{'probe': {marker!r}}}; the "
        f"Runtime API did not hand our event to the container"
    )
    assert body["machine"] == "x86_64", (
        f"the container reports uname -m {body.get('machine')!r} for an amd64 child requested with "
        f"Architectures=['x86_64']"
    )

    # ---- Beats 2 and 3: break exactly one thing -- point at the INDEX instead of the child. ----
    for label, reference in (
        ("by digest", f"{registry}/{repo_name}@{index_digest}"),
        ("by tag", f"{registry}/{repo_name}:multi"),
    ):
        bad_name = ctx.unique_name("sim2real-xsvc-fn-index-")[:64]
        ctx.on_cleanup(lambda _n=bad_name: _cleanup_function(ctx, lam, _n))
        error = _client_error(
            lambda _u=reference, _n=bad_name: lam.create_function(
                FunctionName=_n,
                PackageType="Image",
                Code={"ImageUri": _u},
                Role=role_arn,
                Timeout=30,
                MemorySize=512,
                Architectures=["x86_64"],
                Tags={"sim2real": "ecr-lambda-image-index"},
            )
        )
        assert error.get("Code") == "InvalidParameterValueException", (
            f"CreateFunction accepted or mis-refused an OCI image index referenced {label} "
            f"({reference}): {error!r}. Expected InvalidParameterValueException -- Lambda cannot "
            f"run a manifest list, and a target that takes one is accepting an input real Lambda "
            f"rejects"
        )
        # Beat 4 — effect absent, via an independent read at the consumer.
        absent = _client_error(lambda _n=bad_name: lam.get_function(FunctionName=_n))
        assert absent.get("Code") == "ResourceNotFoundException", (
            f"GetFunction answered {absent!r} for {bad_name!r} after CreateFunction was refused; "
            f"expected ResourceNotFoundException"
        )
        names = set()
        for page in lam.get_paginator("list_functions").paginate():
            names.update(f["FunctionName"] for f in page["Functions"])
        assert bad_name not in names, (
            f"{bad_name!r} appears in ListFunctions despite the refused CreateFunction"
        )
        assert good_name in names, (
            f"{good_name!r} is missing from ListFunctions even though it is Active and was just "
            f"invoked; the listing is not a trustworthy effect-absent observable"
        )

    # ---- Beats 5 and 6: restore -- the IDENTICAL call against the child reference succeeds and the
    #      function runs. This is a second, independent instance, so the restore is not the beat-1
    #      function surviving.
    restored_name = ctx.unique_name("sim2real-xsvc-fn-restored-")[:64]
    ctx.on_cleanup(lambda: _cleanup_function(ctx, lam, restored_name))
    _create_function_with_retry(
        lam,
        name=restored_name,
        image_uri=f"{registry}/{repo_name}@{amd64_digest}",
        role_arn=role_arn,
    )
    _wait_active(lam, restored_name)
    restored_invoke = lam.invoke(
        FunctionName=restored_name, Payload=json.dumps({"probe": "restored"}).encode()
    )
    assert "FunctionError" not in restored_invoke, (
        f"the restored function reported FunctionError {restored_invoke.get('FunctionError')!r}"
    )
    restored_body = json.loads(restored_invoke["Payload"].read())
    assert restored_body["marker"] == marker, (
        f"the restored function's response carried marker {restored_body.get('marker')!r}, expected "
        f"{marker!r}; swapping the reference from the index back to the child must yield the same "
        f"working image"
    )
    assert restored_body["event"] == {"probe": "restored"}, (
        f"the restored function echoed event {restored_body.get('event')!r}, expected "
        f"{{'probe': 'restored'}}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
