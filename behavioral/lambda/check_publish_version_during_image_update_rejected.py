"""publish-version-during-image-update-rejected."""
from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-version-during-image-update-rejected"
GROUP = "image-rollout"
SERVICES = ["lambda"]

_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"
_CONFIG = "application/vnd.docker.container.image.v1+json"
_LAYER = "application/vnd.docker.image.rootfs.diff.tar.gzip"
_ATTEMPTS = 3
_IN_PROGRESS = "The operation cannot be performed at this time. An update is in progress for resource: "

# Static x86-64 Lambda Runtime API client with no libc: it reads /var/task/MARKER once, then
# answers every invocation with {"marker": "<MARKER>"} over plain HTTP to AWS_LAMBDA_RUNTIME_API
# (GET .../invocation/next, POST .../invocation/<id>/response).
_RUNTIME_GZ_B64 = (
    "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"
)
_RUNTIME_SHA256 = "d3b50179236e68e075b6dc89ee48d72736a088bb8a458a8a3034d32103de804c"


def _runtime_binary() -> bytes:
    raw = gzip.decompress(base64.b64decode(_RUNTIME_GZ_B64))
    got = hashlib.sha256(raw).hexdigest()
    assert got == _RUNTIME_SHA256, f"embedded runtime hashed to {got!r}, not {_RUNTIME_SHA256!r}"
    return raw


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=25.0):
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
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
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _cap(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 30.0))


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _rootfs(files):
    """A gzipped tar of ``files`` ({path: (bytes, mode)}) with its parent directories, mtime 0."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        seen = set()
        for path, (data, mode) in sorted(files.items()):
            parts = path.split("/")[:-1]
            for i in range(1, len(parts) + 1):
                folder = "/".join(parts[:i])
                if folder in seen:
                    continue
                seen.add(folder)
                entry = tarfile.TarInfo(folder)
                entry.type, entry.mode, entry.mtime = tarfile.DIRTYPE, 0o755, 0
                tar.addfile(entry)
            entry = tarfile.TarInfo(path)
            entry.size, entry.mode, entry.mtime = len(data), mode, 0
            tar.addfile(entry, io.BytesIO(data))
    plain = buf.getvalue()
    return gzip.compress(plain, mtime=0), plain


def _upload(ecr, repo, blob):
    digest = _sha(blob)
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(blob) - 1, layerPartBlob=blob)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return digest


def _push_image(ecr, repo, repo_uri, runtime, marker):
    """Push a one-layer image whose entrypoint is the runtime and whose MARKER file is ``marker``."""
    packed, plain = _rootfs({
        "var/task/bootstrap": (runtime, 0o755),
        "var/task/MARKER": (marker.encode(), 0o644),
    })
    layer_digest = _upload(ecr, repo, packed)
    config = json.dumps({
        "architecture": "amd64", "os": "linux",
        "config": {"Entrypoint": ["/var/task/bootstrap"], "WorkingDir": "/var/task"},
        "rootfs": {"type": "layers", "diff_ids": [_sha(plain)]},
    }, separators=(",", ":")).encode()
    config_digest = _upload(ecr, repo, config)
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": _MANIFEST,
        "config": {"mediaType": _CONFIG, "size": len(config), "digest": config_digest},
        "layers": [{"mediaType": _LAYER, "size": len(packed), "digest": layer_digest}],
    })
    image = ecr.put_image(repositoryName=repo, imageManifest=manifest,
                          imageManifestMediaType=_MANIFEST, imageTag=marker)["image"]
    return f"{repo_uri}@{image['imageId']['imageDigest']}"


def _role(ctx, iam):
    name = ctx.unique_name("sim2real-imgbusy-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.detach_role_policy(RoleName=n, PolicyArn=_BASIC_POLICY),
        "NoSuchEntity"))
    return arn


def _create_function(ctx, lam, name, role_arn, image_uri):
    """CreateFunction, retried only while Lambda cannot yet assume the new role."""
    deadline = time.monotonic() + _cap(ctx, 120.0)
    delay = 1.0
    for _ in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Role=role_arn, PackageType="Image",
                Code={"ImageUri": image_uri}, Architectures=["x86_64"],
                MemorySize=128, Timeout=10, Tags={"sim2real": CHECK})
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err.get("Message", "")
                    or time.monotonic() > deadline):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"Lambda never accepted the new execution role for {name}")


def _delete_function(lam, name):
    """Delete the function once no code update is running on it, so the delete is not refused."""
    deadline = time.monotonic() + 25.0
    try:
        while lam.get_function_configuration(FunctionName=name).get("LastUpdateStatus") == "InProgress":
            if time.monotonic() > deadline:
                raise AssertionError(f"{name} still has an update InProgress; delete not sent")
            time.sleep(2.0)
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _settle(ctx, lam, fn, field, done, want_s=300.0):
    """Poll GetFunctionConfiguration until ``field`` leaves its transient value; return it."""
    deadline = time.monotonic() + _cap(ctx, want_s)
    while True:
        conf = lam.get_function_configuration(FunctionName=fn)
        if conf.get(field) in done:
            return conf
        if time.monotonic() > deadline:
            raise AssertionError(f"{field} of {fn} still {conf.get(field)!r} at the deadline")
        time.sleep(2.0)


def _served(lam, fn, qualifier="$LATEST"):
    resp = lam.invoke(FunctionName=fn, Qualifier=qualifier, Payload=b"{}")
    body = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"Invoke answered StatusCode={resp['StatusCode']!r} "
        f"FunctionError={resp.get('FunctionError')!r} body={body[:300]!r}"
    )
    return json.loads(body)["marker"]


def _refused_in_window(lam, fn, accepted):
    """PublishVersion sent while the update reads InProgress: its (code, message) when refused,
    None when the update had already settled; accepted while still InProgress fails the check."""
    if lam.get_function_configuration(FunctionName=fn).get("LastUpdateStatus") != "InProgress":
        return None
    try:
        out = lam.publish_version(FunctionName=fn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    accepted.add(out["Version"])
    later = lam.get_function_configuration(FunctionName=fn).get("LastUpdateStatus")
    assert later != "InProgress", (
        f"PublishVersion was accepted while UpdateFunctionCode was still InProgress: "
        f"version {out['Version']!r}"
    )
    return None


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """PublishVersion during an InProgress image update is refused with ResourceConflictException
    and publishes nothing; after the update it publishes a version running the new image."""
    lam = ctx.client("lambda")
    ecr = ctx.client("ecr")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-imgbusy-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    role_arn = _role(ctx, iam)

    repo = ctx.unique_name("sim2real-imgbusy-repo-").lower()
    repo_uri = ecr.create_repository(
        repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]["repositoryUri"]
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=repo, force=True),
        "RepositoryNotFoundException"))
    runtime = _runtime_binary()
    images = {
        "image-a": _push_image(ecr, repo, repo_uri, runtime, "image-a"),
        "image-b": _push_image(ecr, repo, repo_uri, runtime, "image-b"),
    }

    created = _create_function(ctx, lam, fn, role_arn, images["image-a"])
    ctx.on_cleanup(lambda: _delete_function(lam, fn))
    arn = created["FunctionArn"]
    active = _settle(ctx, lam, fn, "State", ("Active", "Failed"))
    assert active["State"] == "Active", (
        f"the image function settled {active['State']!r}: {active.get('StateReason')!r}"
    )
    served = _served(lam, fn)
    assert served == "image-a", f"the deployed image served {served!r}"

    refusal, accepted = None, set()
    current = "image-a"
    for _attempt in range(_ATTEMPTS):
        current = "image-b" if current == "image-a" else "image-a"
        lam.update_function_code(FunctionName=fn, ImageUri=images[current])
        refusal = _refused_in_window(lam, fn, accepted)
        settled = _settle(ctx, lam, fn, "LastUpdateStatus", ("Successful", "Failed"))
        assert settled["LastUpdateStatus"] == "Successful", (
            f"the image update settled {settled['LastUpdateStatus']!r}: "
            f"{settled.get('LastUpdateStatusReason')!r}"
        )
        if refusal is not None:
            break
    assert refusal is not None, f"in {_ATTEMPTS} image updates no PublishVersion met InProgress"
    assert refusal == ("ResourceConflictException", _IN_PROGRESS + arn), (
        f"PublishVersion during the update answered {refusal!r}"
    )

    # The refused call published nothing.
    versions = {v["Version"] for page in lam.get_paginator("list_versions_by_function").paginate(
        FunctionName=fn) for v in page["Versions"]}
    assert versions == {"$LATEST"} | accepted, f"versions after the refusal are {sorted(versions)!r}"

    # The same call succeeds once the update is Successful, and its version runs the new image.
    version = lam.publish_version(FunctionName=fn)["Version"]
    assert version not in versions, f"PublishVersion reused version {version!r}"
    pinned = lam.get_function(FunctionName=fn, Qualifier=version)["Code"]
    assert pinned.get("ResolvedImageUri") == images[current], (
        f"version {version} resolved {pinned.get('ResolvedImageUri')!r}, not the updated image"
    )
    served = _served(lam, fn, version)
    assert served == current, f"version {version} served {served!r}, not the updated {current!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
