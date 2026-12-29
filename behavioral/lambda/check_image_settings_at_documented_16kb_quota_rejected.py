"""image-settings-at-documented-16kb-quota-rejected."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "image-settings-at-documented-16kb-quota-rejected"
GROUP = "packaging"
SERVICES = ["lambda"]

_DOCUMENTED_QUOTA = 16384
_PIECE = 1000
_TOO_LARGE = "The size of Image Config cannot exceed 4k bytes"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``call()`` raises; an unexpected success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _settings(total: int) -> dict:
    """An ImageConfig whose compact JSON is exactly ``total`` bytes, padded through Command."""
    config = {"EntryPoint": ["/opt/app/start"], "Command": [], "WorkingDirectory": "/opt/app"}
    while True:
        size = len(json.dumps(config, separators=(",", ":")))
        missing = total - size
        if missing <= 0:
            break
        # A new list entry costs its characters plus two quotes and, after the first, a comma.
        overhead = 3 if config["Command"] else 2
        config["Command"].append("c" * max(1, min(_PIECE, missing - overhead)))
    assert len(json.dumps(config, separators=(",", ":"))) == total, (
        f"padding missed {total}: built {len(json.dumps(config, separators=(',', ':')))} bytes"
    )
    return config


def _blob(ecr, repo: str, data: bytes) -> str:
    """Upload ``data`` as one blob of ``repo`` and return its digest."""
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(data) - 1, layerPartBlob=data)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return digest


def _push_image(ecr, repo: str) -> str:
    """Push a one-file linux/amd64 image written by this check; return its digest."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for folder in ("opt", "opt/app"):
            node = tarfile.TarInfo(folder)
            node.type, node.mode, node.mtime = tarfile.DIRTYPE, 0o755, 0
            tar.addfile(node)
        note = b"image settings probe\n"
        entry = tarfile.TarInfo("opt/app/NOTE")
        entry.size, entry.mtime, entry.mode = len(note), 0, 0o644
        tar.addfile(entry, io.BytesIO(note))
    layer = raw.getvalue()
    packed = gzip.compress(layer, mtime=0)
    layer_digest = _blob(ecr, repo, packed)
    image_config = json.dumps({
        "architecture": "amd64",
        "os": "linux",
        "config": {"Entrypoint": ["/opt/app/start"], "WorkingDir": "/opt/app"},
        "rootfs": {"type": "layers",
                   "diff_ids": ["sha256:" + hashlib.sha256(layer).hexdigest()]},
    }).encode()
    config_digest = _blob(ecr, repo, image_config)
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": len(image_config), "digest": config_digest},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": len(packed), "digest": layer_digest}],
    })
    return ecr.put_image(repositoryName=repo, imageManifest=manifest)["image"]["imageId"][
        "imageDigest"]


def _until(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last {value!r}")
        time.sleep(2)


def _delete_function(lam, name: str) -> None:
    """Delete the function and wait until a read reports it gone, before its image goes."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function {name} still readable 120s after its delete")
        time.sleep(2)


def _create_with_new_role(ctx, lam, **kwargs) -> dict:
    """CreateFunction, retried while Lambda cannot yet assume the role this check just made."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(120.0, left - 120.0))
    attempt = 0
    while True:
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            pending = (err["Code"] == "InvalidParameterValueException"
                       and "cannot be assumed" in err.get("Message", ""))
            attempt += 1
            if not pending or attempt >= 10 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 15))


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateFunction refuses image settings at the 16 KB the quota page lists, citing a 4k cap,
    and creates nothing, while a 1 KB ImageConfig on the same image is stored verbatim.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_ImageConfig.html
    """
    lam = ctx.client("lambda")
    ecr = ctx.client("ecr")
    iam = ctx.client("iam")

    repo = ctx.unique_name("sim2real-behav-imgcfg-").lower()
    repo_uri = ecr.create_repository(
        repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]["repositoryUri"]
    ctx.on_cleanup(_teardown(lambda r=repo: ecr.delete_repository(repositoryName=r, force=True),
                             "RepositoryNotFoundException"))
    uri_form = rf"{ctx.account}\.dkr\.ecr\.{re.escape(ctx.region)}\.[^/]+/{re.escape(repo)}"
    assert re.fullmatch(uri_form, repo_uri), f"CreateRepository returned URI {repo_uri!r}"
    digest = _push_image(ecr, repo)
    assert digest.startswith("sha256:") and len(digest) == 71, f"image digest {digest!r}"
    image_uri = f"{repo_uri}@{digest}"

    role_name = ctx.unique_name("sim2real-behav-imgcfg-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned Arn {role_arn!r}"
    )

    small = {"EntryPoint": ["/opt/app/start"], "Command": ["c" * _PIECE],
             "WorkingDirectory": "/opt/app"}
    kept = ctx.unique_name("sim2real-behav-imgcfg-")
    ctx.on_cleanup(lambda n=kept: _delete_function(lam, n))
    created = _create_with_new_role(
        ctx, lam, FunctionName=kept, PackageType="Image", Role=role_arn,
        Code={"ImageUri": image_uri}, ImageConfig=small, Tags={"sim2real": CHECK},
    )
    assert created["PackageType"] == "Image", f"PackageType {created.get('PackageType')!r}"
    settled = _until(lambda: lam.get_function_configuration(FunctionName=kept),
                     lambda c: c.get("State") in ("Active", "Failed"), "a terminal State", 180)
    assert settled["State"] == "Active", (
        f"control function State {settled['State']!r} ({settled.get('StateReasonCode')!r})"
    )
    stored = settled.get("ImageConfigResponse", {}).get("ImageConfig")
    assert stored == small, f"stored ImageConfig {stored!r} differs from the 1 KB one sent"

    big = _settings(_DOCUMENTED_QUOTA)
    refused = ctx.unique_name("sim2real-behav-imgcfg-")
    ctx.on_cleanup(lambda n=refused: _delete_function(lam, n))
    got = _error(lambda: lam.create_function(
        FunctionName=refused, PackageType="Image", Role=role_arn,
        Code={"ImageUri": image_uri}, ImageConfig=big, Tags={"sim2real": CHECK},
    ))
    assert got == ("InvalidParameterValueException", _TOO_LARGE), (
        f"a {_DOCUMENTED_QUOTA}-byte ImageConfig drew {got!r}"
    )

    arn = f"arn:{role_arn.split(':')[1]}:lambda:{ctx.region}:{ctx.account}:function:{refused}"
    missing = _error(lambda: lam.get_function(FunctionName=refused))
    assert missing == ("ResourceNotFoundException", f"Function not found: {arn}"), (
        f"the refused function should not exist; GetFunction drew {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
