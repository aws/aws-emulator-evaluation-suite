"""lambda-image-bad-manifest-and-config-rejects-with-distinct-errors."""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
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

CHECK = "lambda-image-bad-manifest-and-config-rejects-with-distinct-errors"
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
@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A broken image or missing tag is refused with distinct errors at the point real AWS refuses it:
    a missing layer at PutImage, a missing tag at CreateFunction, and an empty entrypoint or wrong
    architecture per invoke (Runtime.InvalidEntrypoint, ProcessSpawnFailed) with nothing executed.
    """
    ecr = ctx.client("ecr")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    marker = f"sim2real-marker-{uuid.uuid4().hex}"

    repo = ctx.unique_name("sim2real-xsvc-a4-bad-")
    registry = ecr.create_repository(repositoryName=repo, imageTagMutability="MUTABLE",
                                     tags=[{"Key": "sim2real",
                                            "Value": "lambda-image-bad-manifest-and-config"}])["repository"]["repositoryUri"]
    ctx.on_cleanup(lambda: _delete_repo_verified(ecr, repo))

    # ---- the control, proven working BEFORE any negative ----
    good = _build_image(ctx, ecr, repo, entries=_image_entries(marker),
                        entrypoint=["/var/task/bootstrap"], workdir="/var/task", tag="good")
    control = ctx.unique_name("sim2real-xsvc-a4-ok-fn-")
    _create_function(lam, FunctionName=control, PackageType="Image", Role=_lambda_role_arn(ctx),
                        Code={"ImageUri": f"{registry}:good"}, Timeout=30, MemorySize=512,
                        Architectures=["x86_64"],
                        Tags={"sim2real": "lambda-image-bad-manifest-and-config"})
    ctx.on_cleanup(lambda: _cleanup_fn(ctx, lam, control))
    _wait_active(lam, control)
    body, log = _invoke_body(lam, control)
    assert body["marker"] == marker, f"the control returned marker {body['marker']!r}"
    assert "sim2real-bootstrap-invoke" in log, (
        f"the control's bootstrap wrote no stderr line, so its absence proves nothing in the legs "
        f"below: {log[-400:]!r}"
    )

    # ---- leg A: a manifest naming a layer blob that was never uploaded ----
    def _fabricate(manifest):
        manifest["layers"].append({"mediaType": _LAYER_MEDIA, "size": 1234,
                                   "digest": "sha256:" + "ab" * 32})

    code_a = _error_code(lambda: _build_image(
        ctx, ecr, repo, entries=_image_entries(marker), entrypoint=["/var/task/bootstrap"],
        workdir="/var/task", tag="leg-a", use_put_image=True, manifest_mutate=_fabricate))
    assert code_a == "LayersNotFoundException", (
        f"PutImage with a dangling layer reference gave {code_a!r}"
    )
    # effect absent: ECR stored nothing under that tag.
    assert _error_code(lambda: ecr.describe_images(
        repositoryName=repo, imageIds=[{"imageTag": "leg-a"}])) == "ImageNotFoundException", (
        "the refused manifest was stored under tag leg-a anyway"
    )

    # ---- leg B: an ImageUri naming a tag that does not exist ----
    fn_b = ctx.unique_name("sim2real-xsvc-a4-notag-fn-")
    code_b = _error_code(lambda: lam.create_function(
        FunctionName=fn_b, PackageType="Image", Role=_lambda_role_arn(ctx),
        Code={"ImageUri": f"{registry}:no-such-tag"}, Timeout=30, MemorySize=512))
    assert code_b == "InvalidParameterValueException", (
        f"CreateFunction against a non-existent tag gave {code_b!r}"
    )
    # effect absent: no function, and no log group was ever created for it.
    assert _error_code(lambda: lam.get_function(FunctionName=fn_b)) == "ResourceNotFoundException", (
        f"function {fn_b!r} exists despite the refusal"
    )
    groups = []
    for page in logs.get_paginator("describe_log_groups").paginate(
            logGroupNamePrefix=f"/aws/lambda/{fn_b}"):
        groups.extend(g["logGroupName"] for g in page["logGroups"])
    assert groups == [], f"the refused function left log groups {groups!r}"
    assert _error_code(lambda: ecr.describe_images(
        repositoryName=repo, imageIds=[{"imageTag": "no-such-tag"}])) == "ImageNotFoundException", (
        "ECR reports an image under the tag CreateFunction said does not exist"
    )

    # ---- leg C: a config with neither Entrypoint nor Cmd. Accepted, then refused per invoke. ----
    _build_image(ctx, ecr, repo, entries=_image_entries(marker), entrypoint=None,
                 workdir="/var/task", tag="leg-c")
    fn_c = ctx.unique_name("sim2real-xsvc-a4-noentry-fn-")
    _create_function(lam, FunctionName=fn_c, PackageType="Image", Role=_lambda_role_arn(ctx),
                        Code={"ImageUri": f"{registry}:leg-c"}, Timeout=30, MemorySize=512,
                        Architectures=["x86_64"],
                        Tags={"sim2real": "lambda-image-bad-manifest-and-config"})
    ctx.on_cleanup(lambda: _cleanup_fn(ctx, lam, fn_c))
    cfg_c = _wait_active(lam, fn_c)
    assert cfg_c["State"] == "Active", f"leg C State={cfg_c['State']!r}"
    resp = lam.invoke(FunctionName=fn_c, Payload=b'{"probe":1}', LogType="Tail")
    raw_c = resp["Payload"].read()
    log_c = base64.b64decode(resp["LogResult"]).decode()
    assert resp.get("FunctionError") == "Unhandled", (
        f"leg C FunctionError={resp.get('FunctionError')!r}, payload={raw_c[:300]!r}"
    )
    err_c = json.loads(raw_c)
    assert err_c["errorType"] == "Runtime.InvalidEntrypoint", (
        f"leg C errorType {err_c['errorType']!r}"
    )
    reason_c = err_c["errorMessage"].split(" Error: ", 1)[-1]
    assert reason_c == "empty entrypoint", f"leg C errorMessage reason {reason_c!r}"
    # effect absent: our bootstrap never ran, so its stderr line is not in the log.
    assert "sim2real-bootstrap-invoke" not in log_c, (
        f"leg C executed the bootstrap despite an empty entrypoint: {log_c[-400:]!r}"
    )

    # ---- leg D: the SAME amd64 image, declared arm64. Accepted, then refused per invoke. ----
    fn_d = ctx.unique_name("sim2real-xsvc-a4-archx-fn-")
    _create_function(lam, FunctionName=fn_d, PackageType="Image", Role=_lambda_role_arn(ctx),
                        Code={"ImageUri": f"{registry}:good"}, Timeout=30, MemorySize=512,
                        Architectures=["arm64"],
                        Tags={"sim2real": "lambda-image-bad-manifest-and-config"})
    ctx.on_cleanup(lambda: _cleanup_fn(ctx, lam, fn_d))
    cfg_d = _wait_active(lam, fn_d)
    assert cfg_d["Architectures"] == ["arm64"], f"leg D Architectures {cfg_d['Architectures']!r}"
    assert lam.get_function(FunctionName=fn_d)["Code"]["ResolvedImageUri"] == (
        f"{registry}@{good['manifest_digest']}"
    ), "leg D did not resolve to the same amd64 manifest the control runs"
    resp = lam.invoke(FunctionName=fn_d, Payload=b'{"probe":1}', LogType="Tail")
    raw_d = resp["Payload"].read()
    log_d = base64.b64decode(resp["LogResult"]).decode()
    assert resp.get("FunctionError") == "Unhandled", (
        f"leg D FunctionError={resp.get('FunctionError')!r}, payload={raw_d[:300]!r}"
    )
    err_d = json.loads(raw_d)
    assert err_d["errorType"] == "Runtime.InvalidEntrypoint", (
        f"leg D errorType {err_d['errorType']!r}"
    )
    reason_d = err_d["errorMessage"].split(" Error: ", 1)[-1]
    assert reason_d == "ProcessSpawnFailed", f"leg D errorMessage reason {reason_d!r}"
    assert "sim2real-bootstrap-invoke" not in log_d, (
        f"leg D spawned the amd64 bootstrap on an arm64 function: {log_d[-400:]!r}"
    )

    # ---- the four refusals are pairwise distinct, so a single generic error cannot pass ----
    assert code_a != code_b, f"legs A and B collapsed to the same code {code_a!r}"
    assert reason_c != reason_d, (
        f"legs C and D collapsed to the same runtime reason {reason_c!r}"
    )

    # ---- negative space: only the control and the two accepted-but-broken legs exist ----
    names = set()
    for page in lam.get_paginator("list_functions").paginate():
        names.update(f["FunctionName"] for f in page["Functions"])
    assert control in names, f"the control {control!r} is missing from ListFunctions"
    assert fn_b not in names, f"the refused function {fn_b!r} is listed by ListFunctions"

    # ---- the control still works, after every negative ----
    body, log = _invoke_body(lam, control)
    assert body["marker"] == marker, (
        f"the control returned {body['marker']!r} after the negative legs"
    )
    assert body["argv0"] == "/var/task/bootstrap", (
        f"the control's argv[0] became {body['argv0']!r} after the negative legs"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
