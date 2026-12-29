"""lambda-image-bash-runtime-api-loop."""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
import random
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

CHECK = "lambda-image-bash-runtime-api-loop"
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


def _build_image(ctx, ecr, repo_name, *, entries, entrypoint, workdir, tag, arch="amd64"):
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


def _create_exec_role(ctx) -> str:
    """An execution role this check creates: Lambda trust plus the basic CloudWatch Logs policy."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-xsvc-a4-ric-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=policy_arn))
    return role["Role"]["Arn"]


def _create_function(lam, timeout_s=90.0, **kwargs):
    """CreateFunction, retried only while IAM has not yet propagated the new role to Lambda."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response.get("Error", {})
            propagating = err.get("Code") == "InvalidParameterValueException" and (
                "cannot be assumed by Lambda" in err.get("Message", "")
            )
            if not propagating or time.monotonic() >= deadline:
                raise
        time.sleep(5)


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


# The Runtime Interface Client, in bash, using the base image's own /usr/bin/curl. It is the
# ENTRYPOINT of the image, so what answers an Invoke is a foreign (non-CPython) process that the
# emulator must actually launch inside the rootfs it unpacked.
_BOOTSTRAP = r'''#!/usr/bin/bash
set -uo pipefail
ROLE="default"
API="http://${AWS_LAMBDA_RUNTIME_API}/2018-06-01/runtime"
while true; do
  EVT=$(curl -sS -D /tmp/hdr -X GET "$API/invocation/next")
  RID=$(tr -d '\r' < /tmp/hdr | awk 'tolower($1)=="lambda-runtime-aws-request-id:"{print $2}')
  echo "sim2real-bootstrap-invoke role=$ROLE rid=$RID" >&2
  ROFS=$( { echo x > /var/task/rofs-probe ; } 2>/tmp/rofserr ; echo $? )
  ROFSERR=$(tr -d '"\\' < /tmp/rofserr | tr '\n' ' ')
  printf '{"marker":"%s","role":"%s","argv0":"%s","pwd":"%s","machine":"%s","rid":"%s","event":%s,"rofs_rc":%s,"rofs_err":"%s","pid1":"%s"}' \
      "$(cat /var/task/MARKER)" "$ROLE" "$0" "$PWD" "$(uname -m)" "$RID" "${EVT:-null}" "$ROFS" "$ROFSERR" "$(cat /proc/1/comm)" \
    > /tmp/resp
  curl -sS -X POST -d @/tmp/resp "$API/invocation/$RID/response" >/dev/null
done
'''


# The local docker daemon pulls AWS's Lambda base image (public.ecr.aws/lambda/provided:al2023)
# itself; the image's blobs and manifest go to the registry the target publishes, and every ECR,
# IAM and Lambda call goes to the target.
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A hand-assembled ECR image whose ENTRYPOINT is a bash script really runs on Lambda: it reaches
    the runtime API's invocation/next, is handed our event, and the body it POSTs back is what Invoke
    returns.
    """
    ecr = ctx.client("ecr")
    lam = ctx.client("lambda")
    marker = f"sim2real-marker-{uuid.uuid4().hex}"
    nonce = random.randrange(10 ** 6, 10 ** 9)

    repo = ctx.unique_name("sim2real-xsvc-a4-ric-")
    repo_uri = ecr.create_repository(
        repositoryName=repo, imageTagMutability="MUTABLE",
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )["repository"]["repositoryUri"]
    ctx.on_cleanup(lambda: _delete_repo_verified(ecr, repo))

    built = _build_image(
        ctx, ecr, repo,
        entries=[
            ("./var/task/bootstrap", _BOOTSTRAP.encode(), 0o755),
            ("./var/task/MARKER", marker.encode(), 0o644),
        ],
        entrypoint=["/var/task/bootstrap"],
        workdir="/var/task",
        tag="v1",
    )

    # 1. Every blob we pushed was absent from a fresh repository beforehand and present after, so
    #    the image Lambda is about to run is made of bytes this process uploaded.
    assert built["absent_before"] == built["blob_digests"], (
        f"blobs already present in a fresh repo: "
        f"{sorted(set(built['blob_digests']) - set(built['absent_before']))!r}"
    )
    assert built["present_after"] == built["blob_digests"], (
        f"blobs missing after upload: "
        f"{sorted(set(built['blob_digests']) - set(built['present_after']))!r}"
    )

    # 2. ECR agrees, by content, about the five layers -- sizes come from the blobs, not from us.
    avail = ecr.batch_check_layer_availability(
        repositoryName=repo, layerDigests=built["layer_digests"]
    )
    assert avail["failures"] == [], f"batch_check_layer_availability failures: {avail['failures']!r}"
    by_digest = {la["layerDigest"]: la for la in avail["layers"]}
    for digest, size in zip(built["layer_digests"], built["layer_sizes"]):
        got = by_digest.get(digest)
        assert got is not None, f"layer {digest} absent from {sorted(by_digest)!r}"
        assert got["layerAvailability"] == "AVAILABLE", (
            f"layer {digest} availability {got['layerAvailability']!r}, expected AVAILABLE"
        )
        assert got["layerSize"] == size, (
            f"layer {digest} size {got['layerSize']!r}, expected {size!r}"
        )

    # 3. describe_images reports the digest WE computed, our media type, and a size that is the sum
    #    of the compressed layers plus the config blob -- all content-derived.
    detail = ecr.describe_images(
        repositoryName=repo, imageIds=[{"imageTag": "v1"}]
    )["imageDetails"][0]
    assert detail["imageDigest"] == built["manifest_digest"], (
        f"ECR stored manifest digest {detail['imageDigest']!r}, we pushed "
        f"{built['manifest_digest']!r}"
    )
    assert detail["imageManifestMediaType"] == _MANIFEST_V2, (
        f"imageManifestMediaType {detail['imageManifestMediaType']!r}, expected {_MANIFEST_V2!r}"
    )
    expected_size = sum(built["layer_sizes"]) + built["config_size"]
    assert detail["imageSizeInBytes"] == expected_size, (
        f"imageSizeInBytes {detail['imageSizeInBytes']!r}, expected layers+config = {expected_size!r}"
    )

    # 4. The function.
    fn = ctx.unique_name("sim2real-xsvc-a4-ric-fn-")
    image_uri = f"{repo_uri}:v1"
    role_arn = _create_exec_role(ctx)
    _create_function(
        lam,
        FunctionName=fn, PackageType="Image", Role=role_arn,
        Code={"ImageUri": image_uri}, Timeout=30, MemorySize=512, Architectures=["x86_64"],
        Tags={"sim2real:managed": "true"},
    )
    ctx.on_cleanup(lambda: _cleanup_fn(ctx, lam, fn))
    cfg = _wait_active(lam, fn)

    assert cfg["PackageType"] == "Image", f"PackageType {cfg['PackageType']!r}, expected 'Image'"
    assert "Runtime" not in cfg, (
        f"an Image function reported Runtime={cfg.get('Runtime')!r}; the key must be absent"
    )
    resolved = lam.get_function(FunctionName=fn)["Code"]["ResolvedImageUri"]
    assert resolved == f"{repo_uri}@{built['manifest_digest']}", (
        f"ResolvedImageUri {resolved!r} is not the manifest digest we computed locally "
        f"({built['manifest_digest']!r})"
    )
    assert cfg["CodeSha256"] == built["manifest_digest"].split(":", 1)[1], (
        f"CodeSha256 {cfg['CodeSha256']!r} is not the manifest digest hex "
        f"{built['manifest_digest'].split(':', 1)[1]!r}"
    )

    # 5. Two invokes of the foreign process.
    bodies, logs, rids = [], [], []
    for i in range(2):
        resp = lam.invoke(
            FunctionName=fn, Payload=json.dumps({"probe": nonce}).encode(), LogType="Tail"
        )
        raw = resp["Payload"].read()
        assert "FunctionError" not in resp, (
            f"invoke {i} FunctionError={resp.get('FunctionError')!r}: {raw[:400]!r}"
        )
        assert resp["StatusCode"] == 200, f"invoke {i} StatusCode {resp['StatusCode']!r}: {raw[:200]!r}"
        body = json.loads(raw)
        bodies.append(body)
        rids.append(body["rid"])
        logs.append(base64.b64decode(resp["LogResult"]).decode())

    for i, body in enumerate(bodies):
        assert body["marker"] == marker, (
            f"invoke {i} returned marker {body['marker']!r}; only our layer's bytes carry {marker!r}"
        )
        assert body["argv0"] == "/var/task/bootstrap", (
            f"invoke {i} ran argv[0]={body['argv0']!r}; the image config's Entrypoint was "
            f"['/var/task/bootstrap'], so a different argv[0] means a substituted process"
        )
        assert body["pwd"] == "/var/task", (
            f"invoke {i} $PWD was {body['pwd']!r}; the image config's WorkingDir was '/var/task'"
        )
        assert body["machine"] == "x86_64", f"invoke {i} uname -m was {body['machine']!r}"
        assert body["event"] == {"probe": nonce}, (
            f"invoke {i} was handed {body['event']!r} at invocation/next, we sent "
            f"{{'probe': {nonce}}}"
        )
        assert body["pid1"] == "init", (
            f"invoke {i} saw /proc/1/comm = {body['pid1']!r}, expected the sandbox's 'init'"
        )
        assert body["rofs_rc"] == 1, (
            f"invoke {i} wrote to /var/task and got rc={body['rofs_rc']!r}; the image rootfs must "
            f"be read-only"
        )
        assert body["rofs_err"].strip().split(": ")[-1] == "Read-only file system", (
            f"invoke {i} /var/task write failed with {body['rofs_err']!r}, not EROFS"
        )
        # The service minted this id and the foreign process read it out of the response header of
        # its own invocation/next call.
        assert str(uuid.UUID(body["rid"])) == body["rid"], (
            f"invoke {i} Lambda-Runtime-Aws-Request-Id {body['rid']!r} is not a canonical UUID"
        )
        assert f"sim2real-bootstrap-invoke role=default rid={body['rid']}" in logs[i], (
            f"invoke {i} tailed log has no bootstrap stderr line for rid {body['rid']!r}: "
            f"{logs[i][-400:]!r}"
        )

    assert rids[0] != rids[1], f"both invokes reported the same request id {rids[0]!r}"
    assert re.search(r"Init Duration: [\d.]+ ms", logs[0]), (
        f"the first (cold) invoke's REPORT line has no Init Duration: {logs[0][-400:]!r}"
    )
    assert "Init Duration" not in logs[1], (
        f"the second (warm, serial) invoke reported an Init Duration, so the sandbox was not "
        f"reused: {logs[1][-400:]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
