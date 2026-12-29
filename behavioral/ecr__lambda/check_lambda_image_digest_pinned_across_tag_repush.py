"""lambda-image-digest-pinned-across-tag-repush."""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
import time
import uuid
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "lambda-image-digest-pinned-across-tag-repush"
GROUP = 'container-image'
SERVICES = ['ecr', 'lambda']

# _gzip_tar sets mtime=0 at BOTH the tar-entry and the gzip level, so the layer bytes -- and
# therefore every digest below -- are reproducible. Blobs go over the plain Docker Registry v2 HTTP
# API, so NO container runtime is needed: the image is built and pushed with boto3 and the stdlib.

_PUBLIC_REPO = "lambda/provided"
_PUBLIC_TAG = "al2023"
_MANIFEST_V2 = "application/vnd.docker.distribution.manifest.v2+json"
_LAYER_MEDIA = "application/vnd.docker.image.rootfs.diff.tar.gzip"
_CONFIG_MEDIA = "application/vnd.docker.container.image.v1+json"
def _error_code(fn):
    """Exact error code, or a sentinel that CANNOT be confused with one when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code")
    return "<<CALL UNEXPECTEDLY SUCCEEDED>>"


def _delete_repo_verified(ecr, name, timeout_s=90):
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "RepositoryNotFoundException":
            return
        raise
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if _error_code(
            lambda: ecr.describe_repositories(repositoryNames=[name])
        ) == "RepositoryNotFoundException":
            return
        time.sleep(1.0)
    raise AssertionError(f"repository {name!r} still present {timeout_s}s after force delete")


def _sha256_digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _gzip_tar(entries):
    """A real rootfs layer as gzip(tar), stdlib only, byte-reproducible. Returns (gz, raw)."""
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


def _put_manifest(proxy, repo_name, basic_token, ref, body):
    req = urllib.request.Request(
        f"{proxy}/v2/{repo_name}/manifests/{ref}",
        data=body,
        headers={"Authorization": f"Basic {basic_token}", "Content-Type": _MANIFEST_V2},
        method="PUT",
    )
    urllib.request.urlopen(req, timeout=120)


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


def _build_image(ctx, ecr, repo_name, *, entries, entrypoint, workdir, tag, arch="amd64",
                 use_put_image=False, manifest_mutate=None):
    """Mirror the public base + append ONE stdlib-built layer, and hand-write the config and the
    manifest. Every digest is taken over the exact bytes pushed -- re-serializing anywhere would
    invalidate it and ECR would refuse the manifest."""
    base_cfg, base_layers = _fetch_public_base(ctx, arch)
    gz, raw = _gzip_tar(entries)
    gz_digest, raw_digest = _sha256_digest(gz), _sha256_digest(raw)

    cfg = json.loads(json.dumps(base_cfg))
    cfg["config"]["Entrypoint"] = entrypoint
    cfg["config"]["Cmd"] = None
    cfg["config"]["WorkingDir"] = workdir
    cfg["rootfs"]["diff_ids"] = list(base_cfg["rootfs"]["diff_ids"]) + [raw_digest]
    cfg["history"] = list(base_cfg.get("history", [])) + [
        {"created": "1970-01-01T00:00:00Z", "created_by": "sim2real stdlib layer"}
    ]
    cfg.pop("created", None)
    cfg_bytes = json.dumps(cfg, separators=(",", ":")).encode()
    cfg_digest = _sha256_digest(cfg_bytes)

    manifest = {
        "schemaVersion": 2,
        "mediaType": _MANIFEST_V2,
        "config": {"mediaType": _CONFIG_MEDIA, "size": len(cfg_bytes), "digest": cfg_digest},
        "layers": [
            {"mediaType": d["mediaType"], "size": d["size"], "digest": d["digest"]}
            for d, _ in base_layers
        ] + [{"mediaType": _LAYER_MEDIA, "size": len(gz), "digest": gz_digest}],
    }
    if manifest_mutate is not None:
        manifest_mutate(manifest)
    man_bytes = json.dumps(manifest, separators=(",", ":")).encode()

    auth = ecr.get_authorization_token()["authorizationData"][0]
    basic, proxy = auth["authorizationToken"], ctx.endpoint_url(auth["proxyEndpoint"].rstrip("/"))
    blobs = [(d["digest"], blob) for d, blob in base_layers]
    blobs.append((gz_digest, gz))
    blobs.append((cfg_digest, cfg_bytes))
    absent_before = [d for d, _ in blobs if not _blob_present(proxy, repo_name, basic, d)]
    for digest, data in blobs:
        _push_blob(ctx, proxy, repo_name, basic, digest, data)
    present_after = [d for d, _ in blobs if _blob_present(proxy, repo_name, basic, d)]
    if use_put_image:
        # ecr:PutImage instead of the registry PUT, so a refusal arrives as a botocore error code
        # rather than an HTTP status this check would have to translate.
        ecr.put_image(repositoryName=repo_name, imageManifest=man_bytes.decode(),
                      imageManifestMediaType=_MANIFEST_V2, imageTag=tag)
    else:
        _put_manifest(proxy, repo_name, basic, tag, man_bytes)
    return {
        "manifest_digest": _sha256_digest(man_bytes),
        "config_digest": cfg_digest,
        "config_size": len(cfg_bytes),
        "layer_digests": [d["digest"] for d, _ in base_layers] + [gz_digest],
        "layer_sizes": [d["size"] for d, _ in base_layers] + [len(gz)],
        "blob_digests": [d for d, _ in blobs],
        "absent_before": absent_before,
        "present_after": present_after,
    }


_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_BASIC_EXEC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_ROLES: dict = {}


def _lambda_role_arn(ctx):
    """The execution role this check creates on first use (one per run) and deletes at teardown."""
    held = _ROLES.get(id(ctx))
    if held is not None and held[0] is ctx:
        return held[1]
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-a4-lambda-exec-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
                          Tags=[{"Key": "sim2real:managed", "Value": "true"}])["Role"]["Arn"]

    def _teardown():
        try:
            iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_EXEC)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown)
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_EXEC)
    _ROLES[id(ctx)] = (ctx, arn)
    return arn


def _create_function(lam, timeout_s=180, **kwargs):
    """CreateFunction, retrying only the refusal a freshly created execution role produces until
    IAM propagates it. Bounded, and it raises on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            last = exc.response.get("Error", {})
            if last.get("Code") == "InvalidParameterValueException" and (
                "cannot be assumed" in last.get("Message", "")
            ):
                time.sleep(5.0)
                continue
            raise
    raise AssertionError(f"CreateFunction never got past the role's IAM propagation: {last!r}")


def _cleanup_fn(ctx, lam, name):
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    # /aws/lambda/<fn> is created by the SERVICE, seconds AFTER the first invoke, so a bare
    # delete_log_group here races the group into existence, loses, and orphans the group.
    # Wait for it.
    group = f"/aws/lambda/{name}"
    logs = ctx.client("logs")
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            break
        time.sleep(2.0)
    try:
        logs.delete_log_group(logGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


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


# The Runtime Interface Client, in bash, using the base image's own /usr/bin/curl. It is the image
# config's ENTRYPOINT, so what answers an Invoke is a foreign (non-CPython) process the emulator has
# to launch inside the rootfs it unpacked, and the marker it prints can only come from the layer
# bytes this check built.
_BOOTSTRAP = r"""#!/usr/bin/bash
set -uo pipefail
API="http://${AWS_LAMBDA_RUNTIME_API}/2018-06-01/runtime"
while true; do
  EVT=$(curl -sS -D /tmp/hdr -X GET "$API/invocation/next")
  RID=$(tr -d '\r' < /tmp/hdr | awk 'tolower($1)=="lambda-runtime-aws-request-id:"{print $2}')
  echo "sim2real-bootstrap-invoke rid=$RID" >&2
  printf '{"marker":"%s","argv0":"%s","pwd":"%s","machine":"%s","rid":"%s","event":%s}' \
      "$(cat /var/task/MARKER)" "$0" "$PWD" "$(uname -m)" "$RID" "${EVT:-null}" > /tmp/resp
  curl -sS -X POST -d @/tmp/resp "$API/invocation/$RID/response" >/dev/null
done
"""


def _image_entries(marker):
    return [
        ("./var/task/bootstrap", _BOOTSTRAP.encode(), 0o755),
        ("./var/task/MARKER", marker.encode(), 0o644),
    ]


def _invoke_body(lam, fn, qualifier=None):
    """Invoke and return (parsed body, tailed log). Fails loudly on any FunctionError."""
    extra = {"Qualifier": qualifier} if qualifier else {}
    resp = lam.invoke(FunctionName=fn, Payload=b'{"probe":1}', LogType="Tail", **extra)
    raw = resp["Payload"].read()
    log = base64.b64decode(resp["LogResult"]).decode()
    assert "FunctionError" not in resp, (
        f"{fn}: FunctionError={resp.get('FunctionError')!r} payload={raw[:400]!r} log={log[-400:]!r}"
    )
    assert resp["StatusCode"] == 200, f"{fn}: StatusCode {resp['StatusCode']!r}: {raw[:200]!r}"
    return json.loads(raw), log


def _wait_updated(lam, fn, timeout_s=240):
    """Poll until an in-flight UpdateFunction* has settled, then assert it settled SUCCESSFULLY."""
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


# The local docker daemon pulls AWS's Lambda base image (public.ecr.aws/lambda/provided:al2023)
# itself; the image's blobs and manifest go to the registry the target publishes, and every ECR,
# IAM and Lambda call goes to the target.
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane",
      "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A function pins the manifest digest it resolved at create time: re-pushing the tag does not change
    what it executes, only UpdateFunctionCode does, a published version stays on the old digest, and
    an IMMUTABLE repository refuses the re-push.
    """
    ecr = ctx.client("ecr")
    lam = ctx.client("lambda")
    m1 = f"sim2real-marker-{uuid.uuid4().hex}"
    m2 = f"sim2real-marker-{uuid.uuid4().hex}"
    assert m1 != m2, "the two markers collided, which would make every leg below vacuous"

    repo = ctx.unique_name("sim2real-xsvc-a4-pin-")
    registry = ecr.create_repository(repositoryName=repo, imageTagMutability="MUTABLE",
                          tags=[{"Key": "sim2real:managed", "Value": "true"}])["repository"]["repositoryUri"]
    ctx.on_cleanup(lambda: _delete_repo_verified(ecr, repo))

    b1 = _build_image(ctx, ecr, repo, entries=_image_entries(m1),
                      entrypoint=["/var/task/bootstrap"], workdir="/var/task", tag="v1")
    d1 = b1["manifest_digest"]

    fn = ctx.unique_name("sim2real-xsvc-a4-pin-fn-")
    _create_function(lam, FunctionName=fn, PackageType="Image", Role=_lambda_role_arn(ctx),
                        Code={"ImageUri": f"{registry}:v1"}, Timeout=30, MemorySize=512,
                        Tags={"sim2real:managed": "true"})
    ctx.on_cleanup(lambda: _cleanup_fn(ctx, lam, fn))
    cfg = _wait_active(lam, fn)
    sha_before = cfg["CodeSha256"]

    # 1. Create time resolved the tag to the digest we computed locally, and CodeSha256 IS that
    #    digest -- so an emulator that stores the uri string has nowhere to hide.
    assert lam.get_function(FunctionName=fn)["Code"]["ResolvedImageUri"] == f"{registry}@{d1}", (
        f"ResolvedImageUri {lam.get_function(FunctionName=fn)['Code']['ResolvedImageUri']!r} "
        f"is not {registry}@{d1}"
    )
    assert sha_before == d1.split(":", 1)[1], (
        f"CodeSha256 {sha_before!r} is not the manifest digest hex {d1.split(':', 1)[1]!r}"
    )
    body, _log = _invoke_body(lam, fn)
    assert body["marker"] == m1, f"the first invoke returned marker {body['marker']!r}, not {m1!r}"

    version = lam.publish_version(FunctionName=fn)["Version"]
    assert lam.get_function(FunctionName=fn, Qualifier=version)["Code"]["ResolvedImageUri"] == (
        f"{registry}@{d1}"
    ), f"published version {version} did not pin {d1!r}"

    # 2. Move the MUTABLE tag to a different image. Same tag, different bytes.
    b2 = _build_image(ctx, ecr, repo, entries=_image_entries(m2),
                      entrypoint=["/var/task/bootstrap"], workdir="/var/task", tag="v1")
    d2 = b2["manifest_digest"]
    assert d1 != d2, f"both builds produced manifest digest {d1!r}; the markers did not differ"

    tagged = ecr.describe_images(repositoryName=repo,
                                imageIds=[{"imageTag": "v1"}])["imageDetails"][0]
    assert tagged["imageDigest"] == d2, (
        f"after the re-push, tag v1 resolves to {tagged['imageDigest']!r}, expected {d2!r}"
    )
    orphan = ecr.describe_images(repositoryName=repo,
                                imageIds=[{"imageDigest": d1}])["imageDetails"][0]
    assert orphan.get("imageTags", []) == [], (
        f"the displaced image {d1!r} still carries tags {orphan.get('imageTags')!r}"
    )

    # 3. Lambda did NOT re-resolve, and the warm sandbox keeps running the pinned image.
    assert lam.get_function(FunctionName=fn)["Code"]["ResolvedImageUri"] == f"{registry}@{d1}", (
        f"the tag move rewrote the function's code identity to "
        f"{lam.get_function(FunctionName=fn)['Code']['ResolvedImageUri']!r}"
    )
    body, _log = _invoke_body(lam, fn)
    assert body["marker"] == m1, (
        f"the warm invoke after the tag move returned {body['marker']!r}; the function is pinned to "
        f"{d1!r}, whose layer carries {m1!r}"
    )

    # 4. A config-only update recycles the sandbox WITHOUT touching code identity, so the next
    #    invoke is a genuine cold start that must pull the pinned digest again. Measured: the
    #    tailed REPORT line carries Init Duration exactly on that invoke.
    lam.update_function_configuration(FunctionName=fn, Description="sim2real cold-start force")
    cfg = _wait_updated(lam, fn)
    assert cfg["CodeSha256"] == sha_before, (
        f"a Description-only update changed CodeSha256 to {cfg['CodeSha256']!r}"
    )
    assert lam.get_function(FunctionName=fn)["Code"]["ResolvedImageUri"] == f"{registry}@{d1}", (
        "a config-only update re-resolved the image tag"
    )
    body, log = _invoke_body(lam, fn)
    assert re.search(r"Init Duration: [\d.]+ ms", log), (
        f"the invoke after the config update reported no Init Duration, so the sandbox was NOT "
        f"recycled and this leg proves nothing: {log[-400:]!r}"
    )
    assert body["marker"] == m1, (
        f"the COLD invoke after the tag move returned {body['marker']!r}: the emulator re-resolved "
        f"the tag at container start instead of honouring the pinned digest {d1!r}"
    )

    # 5. Only UpdateFunctionCode moves the pin -- and then the new content really runs.
    lam.update_function_code(FunctionName=fn, ImageUri=f"{registry}:v1")
    cfg = _wait_updated(lam, fn)
    assert lam.get_function(FunctionName=fn)["Code"]["ResolvedImageUri"] == f"{registry}@{d2}", (
        f"UpdateFunctionCode left the function on "
        f"{lam.get_function(FunctionName=fn)['Code']['ResolvedImageUri']!r}, expected {d2!r}"
    )
    assert cfg["CodeSha256"] == d2.split(":", 1)[1], (
        f"CodeSha256 after the update is {cfg['CodeSha256']!r}, expected {d2.split(':', 1)[1]!r}"
    )
    body, _log = _invoke_body(lam, fn)
    assert body["marker"] == m2, f"after UpdateFunctionCode the invoke returned {body['marker']!r}"

    # 6. The published version is still the OLD rootfs, so two distinct images are live at once.
    body, _log = _invoke_body(lam, fn, qualifier=version)
    assert body["marker"] == m1, (
        f"version {version} returned {body['marker']!r}; a published version pins its digest {d1!r} "
        f"permanently"
    )

    # ---- negative arm: break exactly one thing, imageTagMutability ----
    repo_imm = ctx.unique_name("sim2real-xsvc-a4-imm-")
    ecr.create_repository(repositoryName=repo_imm, imageTagMutability="IMMUTABLE",
                          tags=[{"Key": "sim2real:managed", "Value": "true"}])
    ctx.on_cleanup(lambda: _delete_repo_verified(ecr, repo_imm))
    imm1 = _build_image(ctx, ecr, repo_imm, entries=_image_entries(m1),
                        entrypoint=["/var/task/bootstrap"], workdir="/var/task", tag="v1",
                        use_put_image=True)
    assert imm1["manifest_digest"] == d1, (
        f"the same inputs built {imm1['manifest_digest']!r} in a second repository but {d1!r} in "
        f"the first -- the build is not byte-reproducible, so no digest assertion above is safe"
    )
    code = _error_code(lambda: _build_image(
        ctx, ecr, repo_imm, entries=_image_entries(m2), entrypoint=["/var/task/bootstrap"],
        workdir="/var/task", tag="v1", use_put_image=True))
    assert code == "ImageTagAlreadyExistsException", (
        f"re-pushing tag v1 into an IMMUTABLE repository gave {code!r}"
    )
    # effect absent: the refused manifest was never stored, and the tag never moved.
    assert _error_code(lambda: ecr.describe_images(
        repositoryName=repo_imm, imageIds=[{"imageDigest": d2}])) == "ImageNotFoundException", (
        f"the refused manifest {d2!r} is present in {repo_imm!r} anyway"
    )
    still = ecr.describe_images(repositoryName=repo_imm,
                               imageIds=[{"imageTag": "v1"}])["imageDetails"][0]
    assert still["imageDigest"] == d1, (
        f"tag v1 in the IMMUTABLE repository moved to {still['imageDigest']!r}"
    )
    # positive control, in this same file: the MUTABLE repo accepted the very same re-push, and the
    # function built from it is still serving the digest UpdateFunctionCode pinned.
    assert ecr.describe_images(repositoryName=repo,
                              imageIds=[{"imageTag": "v1"}])["imageDetails"][0]["imageDigest"] == d2, (
        "the control (MUTABLE) repository's tag move did not survive"
    )
    body, _log = _invoke_body(lam, fn)
    assert body["marker"] == m2, (
        f"the control function stopped working after the negative arm: {body['marker']!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
