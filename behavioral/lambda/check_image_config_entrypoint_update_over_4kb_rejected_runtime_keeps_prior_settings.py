"""image-config-entrypoint-update-over-4kb-rejected-runtime-keeps-prior-settings."""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import tempfile
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "image-config-entrypoint-update-over-4kb-rejected-runtime-keeps-prior-settings"
GROUP = "packaging"
SERVICES = ["lambda"]

# AWS-published Lambda Python base image, pinned by digest.
_BASE = "public.ecr.aws/lambda/python:3.12@sha256:238f6bfd2c1c188aff3955c2f7ceb767fe9da1b3597d84264426a11690fcf2d7"

_APP = """import os


def handler(event, context):
    return {"mark": os.environ.get("IMAGE_SETTINGS_MARK")}
"""


def _entry_point(mark):
    """A shell entry point that exports mark and then starts the image's own runtime entry point."""
    return ["/bin/sh", "-c", f"export IMAGE_SETTINGS_MARK={mark}; exec /lambda-entrypoint.sh app.handler"]


_FIRST_MARK = "s" * 1900
_OVER_MARK = "q" * 4200
_INSIDE_MARK = "r" * 900

_SIZE_REFUSAL = ("InvalidParameterValueException", "The size of Image Config cannot exceed 4k bytes")
_ROLE_NOT_READY = "The role defined for the function cannot be assumed by Lambda."


def _refusal(call):
    """(code, message) of the ClientError call() raises; a success raises AssertionError."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _gone(undo, *not_found):
    """Run undo(); only the resource's own not-found codes count as already deleted."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
            raise


def _sh(ctx, argv, *, what, timeout_s, stdin=None):
    """Run one local command with the check's own identity; a non-zero exit fails naming it."""
    done = subprocess.run(argv, env=ctx.subprocess_env(), input=stdin, capture_output=True,
                          text=True, timeout=timeout_s)
    assert done.returncode == 0, f"{what} failed (rc={done.returncode}): {done.stderr[-400:]}"
    return done


def _push_image(ctx, ecr, repo_uri):
    """Build the handler on the pinned base image, push it, and return its digest-pinned URI."""
    build = tempfile.mkdtemp(prefix="sim2real-imgcfg-")
    ctx.on_cleanup(lambda: shutil.rmtree(build, ignore_errors=True))
    with open(os.path.join(build, "app.py"), "w", encoding="utf-8") as fh:
        fh.write(_APP)
    with open(os.path.join(build, "Dockerfile"), "w", encoding="utf-8") as fh:
        fh.write(f"FROM {_BASE}\nCOPY app.py ${{LAMBDA_TASK_ROOT}}\nCMD [\"app.handler\"]\n")
    published_registry, repo_path = repo_uri.split("/", 1)
    registry = urllib.parse.urlsplit(ctx.endpoint_url(published_registry)).netloc
    ref = f"{registry}/{repo_path}:settings"
    _sh(ctx, ["docker", "build", "--provenance=false", "--sbom=false", "--platform", "linux/amd64",
              "-t", ref, build], what="docker build", timeout_s=300)
    ctx.on_cleanup(lambda: subprocess.run(["docker", "image", "rm", "-f", ref],
                                          env=ctx.subprocess_env(), capture_output=True,
                                          timeout=60))
    auth = ecr.get_authorization_token()["authorizationData"][0]
    secret = base64.b64decode(auth["authorizationToken"]).decode().split(":", 1)[1]
    _sh(ctx, ["docker", "login", "--username", "AWS", "--password-stdin", registry],
        what="docker login to the repository's registry", timeout_s=60, stdin=secret)
    _sh(ctx, ["docker", "push", ref], what="docker push", timeout_s=300)
    digest = ecr.describe_images(repositoryName=repo_path,
                                 imageIds=[{"imageTag": "settings"}])["imageDetails"][0]["imageDigest"]
    return f"{repo_uri}@{digest}"


def _create_function(lam, **kwargs):
    """CreateFunction, retried with backoff only while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            if exc.response["Error"].get("Message") != _ROLE_NOT_READY or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _settled(lam, name, budget_s=240.0):
    """Poll the configuration until the function is Active with no update in progress."""
    deadline = time.monotonic() + budget_s
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get("State") == "Failed" or cfg.get("LastUpdateStatus") == "Failed":
            raise AssertionError(f"function reached a failed state: {cfg.get('StateReasonCode')}, "
                                 f"{cfg.get('LastUpdateStatusReasonCode')}")
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus") in (None, "Successful"):
            return cfg
        if time.monotonic() > deadline:
            raise AssertionError(f"function not settled within {budget_s}s: State={cfg.get('State')}, "
                                 f"LastUpdateStatus={cfg.get('LastUpdateStatus')}")
        time.sleep(2.0)


def _runtime_mark(lam, name):
    """Invoke the function and return the marker its runtime process was started with."""
    out = lam.invoke(FunctionName=name, Payload=b"{}")
    body = out["Payload"].read()
    assert "FunctionError" not in out, f"handler failed: {out.get('FunctionError')} {body[:300]!r}"
    return json.loads(body)["mark"]


def _shape(value):
    """A long marker reported by its first letter and length."""
    return None if value is None else (value[:1], len(value))


def _delete_function(lam, name):
    """Delete the function and wait until a read no longer finds it."""
    _gone(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    deadline = time.monotonic() + 120.0
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function {name} still readable 120s after its delete")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:native",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """An image function's EntryPoint update past the 4 KB ImageConfig ceiling is refused: the stored
    settings and what its runtime starts with stay as before, and a shorter update applies.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/images-create.html
    """
    from fidelity_tests_runner import require_tools

    require_tools("docker")
    info = subprocess.run(["docker", "info"], env=ctx.subprocess_env(), capture_output=True,
                          text=True, timeout=60)
    assert info.returncode == 0, f"docker daemon unavailable: {info.stderr[-300:]}"

    lam = ctx.client("lambda")
    ecr = ctx.client("ecr")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    repo = ctx.unique_name("sim2real-imgcfg-")
    repo_uri = ecr.create_repository(repositoryName=repo, tags=tag)["repository"]["repositoryUri"]
    ctx.on_cleanup(lambda: _gone(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                                 "RepositoryNotFoundException"))
    image_uri = _push_image(ctx, ecr, repo_uri)

    role_name = ctx.unique_name("sim2real-imgcfg-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-imgcfg-fn-")
    first = {"EntryPoint": _entry_point(_FIRST_MARK)}
    created = _create_function(
        lam, FunctionName=name, PackageType="Image", Code={"ImageUri": image_uri}, Role=role_arn,
        ImageConfig=first, Timeout=30, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _delete_function(lam, name))
    function_arn = created["FunctionArn"]

    stored = _settled(lam, name)["ImageConfigResponse"]["ImageConfig"]
    assert stored == first, f"created ImageConfig read back with keys {sorted(stored)}, not as sent"
    seen = _runtime_mark(lam, name)
    assert seen == _FIRST_MARK, f"runtime started with marker {_shape(seen)}, expected ('s', 1900)"

    over = {"EntryPoint": _entry_point(_OVER_MARK)}
    got = _refusal(lambda: lam.update_function_configuration(FunctionName=name, ImageConfig=over))
    assert got == _SIZE_REFUSAL, f"expected {_SIZE_REFUSAL!r} for the oversized EntryPoint, got {got!r}"

    kept = _settled(lam, name)["ImageConfigResponse"]["ImageConfig"]
    assert kept == first, "the refused update must leave the stored ImageConfig as it was"
    still = _runtime_mark(lam, name)
    assert still == _FIRST_MARK, (
        f"after the refusal the runtime started with marker {_shape(still)}, expected ('s', 1900)"
    )

    inside = {"EntryPoint": _entry_point(_INSIDE_MARK)}
    lam.update_function_configuration(FunctionName=name, ImageConfig=inside)
    applied = _settled(lam, name)["ImageConfigResponse"]["ImageConfig"]
    assert applied == inside, "the update inside the ceiling should be stored as sent"
    now = _runtime_mark(lam, name)
    assert now == _INSIDE_MARK, f"after the update the runtime marker is {_shape(now)}, expected ('r', 900)"

    _delete_function(lam, name)
    missing = _refusal(lambda: lam.get_function_configuration(FunctionName=name))
    expected = ("ResourceNotFoundException", f"Function not found: {function_arn}")
    assert missing == expected, f"expected {expected!r} after delete, got {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
