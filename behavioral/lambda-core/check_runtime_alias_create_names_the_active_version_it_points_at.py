"""runtime-alias-create-names-the-active-version-it-points-at."""
from __future__ import annotations

import base64
import json
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "runtime-alias-create-names-the-active-version-it-points-at"
GROUP = "runtime-aliases"
SERVICES = ["lambda-core"]

_BASE = (
    "public.ecr.aws/lambda/provided:al2023"
    "@sha256:22bf663c42c601e43a2bbf21f0f73710494e23447c391fa695908296dc6c9f54"
)
_BOOTSTRAP = "#!/bin/sh\n# Runtime published for alias bookkeeping only; it serves no invokes.\nexit 0\n"
_BUILD_TIMEOUT_S = 600
_PUSH_TIMEOUT_S = 600
_VERSION_ACTIVE_TIMEOUT_S = 900
_ALIAS_ACTIVE_TIMEOUT_S = 300
_SETTLED = ("PENDING_DELETION", "DELETING")


def _runtime_arn_re(ctx, name: str) -> str:
    """Pattern for the ARN of runtime ``name`` in this check's own account and Region."""
    return (rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
            rf":runtime/{re.escape(name)}")


def _deadline_s(ctx, cap_s: float) -> float:
    """``cap_s`` bounded by the runner's remaining time, keeping a margin for cleanup."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _wait_for(ctx, read, done, *, cap_s: float, what: str):
    """Re-read until ``done(value)``; raise naming ``what`` and the last value otherwise."""
    stop = time.monotonic() + _deadline_s(ctx, cap_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"gave up waiting for {what}; last read was {value!r}")
        time.sleep(2)


def _sh(ctx, env, argv, *, cap_s: float, stdin: str | None = None) -> str:
    """Run one container-tool command and require exit status 0."""
    r = subprocess.run(argv, env=env, input=stdin, capture_output=True, text=True,
                       timeout=_deadline_s(ctx, cap_s))
    assert r.returncode == 0, f"{argv[:2]!r} exited {r.returncode}: {(r.stdout + r.stderr)[-1000:]!r}"
    return r.stdout


def _schedule_delete(read, delete, missing: str):
    """Cleanup that schedules a runtime resource for deletion unless it already is or is gone."""

    def undo() -> None:
        try:
            if read()["State"] in _SETTLED:
                return
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return undo


def _publish_image(ctx, runtime_name: str) -> str:
    """Build a runtime image from the Lambda OS-only base, push it to a repository this check
    owns that only this runtime may read, and return the image URI Lambda is given."""
    require_tools("docker")
    ecr = ctx.client("ecr")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    work = Path(tempfile.mkdtemp(prefix="sim2real-cmr-"))
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))
    env = ctx.subprocess_env()
    if not env.get("DOCKER_CONFIG"):
        (work / "cfg").mkdir(mode=0o700)
        env["DOCKER_CONFIG"] = str(work / "cfg")
    probe = subprocess.run(["docker", "info"], env=env, capture_output=True, text=True, timeout=60)
    assert probe.returncode == 0, f"container daemon not reachable: {probe.stderr[-400:]!r}"

    repo_name = ctx.unique_name("sim2real-cmr-img-")
    repo = ecr.create_repository(repositoryName=repo_name,
                                 tags=[{"Key": "sim2real", "Value": CHECK}])["repository"]
    ctx.on_cleanup(lambda n=repo_name: _drop_repository(ecr, n))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Sid": "RuntimeImageRead", "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:DescribeImages"],
        "Condition": {
            "StringEquals": {"aws:SourceAccount": ctx.account},
            "ArnLike": {"aws:SourceArn":
                        f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:runtime/{runtime_name}"},
        },
    }]}
    ecr.set_repository_policy(repositoryName=repo_name, policyText=json.dumps(policy))

    src = work / "src"
    src.mkdir()
    (src / "Dockerfile").write_text(f"FROM {_BASE}\nCOPY bootstrap /var/runtime/bootstrap\n")
    (src / "bootstrap").write_text(_BOOTSTRAP)
    (src / "bootstrap").chmod(0o755)

    auth = ecr.get_authorization_token()["authorizationData"][0]
    secret = base64.b64decode(auth["authorizationToken"]).decode().split(":", 1)[1]
    host = urlsplit(ctx.endpoint_url(auth["proxyEndpoint"])).netloc
    _sh(ctx, env, ["docker", "login", "--username", "AWS", "--password-stdin", host],
        cap_s=120, stdin=secret)
    local = f"{host}/{repo_name}:v1"
    ctx.on_cleanup(lambda: _drop_local_image(env, local))
    _sh(ctx, env, ["docker", "build", "--platform", "linux/amd64", "-t", local, str(src)],
        cap_s=_BUILD_TIMEOUT_S)
    _sh(ctx, env, ["docker", "push", local], cap_s=_PUSH_TIMEOUT_S)
    return f"{repo['repositoryUri']}:v1"


def _drop_local_image(env, ref: str) -> None:
    r = subprocess.run(["docker", "image", "rm", "-f", ref], env=env, capture_output=True,
                       text=True, timeout=120)
    if r.returncode != 0 and "No such image" not in r.stderr:
        raise RuntimeError(f"removing the local build {ref!r} exited {r.returncode}: {r.stderr[-400:]!r}")


def _drop_repository(ecr, name: str) -> None:
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


@tags("axis:happy-path", "cap:c2", "concern:representation", "dp:native",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateRuntimeAlias on an ACTIVE runtime version returns the alias ARN under the runtime,
    the version name and ARN it points at and its description; reads and the listing agree.

    Reference: https://docs.aws.amazon.com/lambda/latest/lambda-core/API_CreateRuntimeAlias.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/cmr-versions.html
    """
    core = ctx.client("lambda-core")
    runtime = ctx.unique_name("sim2real-cmr-")
    image_uri = _publish_image(ctx, runtime)

    created = core.create_runtime(Name=runtime, Description="runtime for alias creation",
                                  Tags={"sim2real": CHECK})
    ctx.on_cleanup(_schedule_delete(
        lambda: core.get_runtime(RuntimeName=runtime),
        lambda: core.delete_runtime(RuntimeName=runtime, RecoveryWindowInDays=7),
        "ResourceNotFoundException"))
    runtime_arn = created["Arn"]
    assert re.fullmatch(_runtime_arn_re(ctx, runtime), runtime_arn), (
        f"CreateRuntime returned Arn {runtime_arn!r}, not this account and Region's ARN for the runtime")

    version = core.create_runtime_version(RuntimeName=runtime, Name="v1", ImageUri=image_uri)
    ctx.on_cleanup(_schedule_delete(
        lambda: core.get_runtime_version(RuntimeName=runtime, Name="v1"),
        lambda: core.delete_runtime_version(RuntimeName=runtime, Name="v1",
                                            RecoveryWindowInDays=7),
        "ResourceNotFoundException"))
    assert version["Arn"] == f"{runtime_arn}/version/v1", (
        f"CreateRuntimeVersion returned Arn {version['Arn']!r}, expected the runtime ARN + /version/v1")
    active = _wait_for(ctx, lambda: core.get_runtime_version(RuntimeName=runtime, Name="v1"),
                       lambda v: v["State"] in ("ACTIVE", "FAILED"),
                       cap_s=_VERSION_ACTIVE_TIMEOUT_S, what="runtime version v1 to settle")
    assert active["State"] == "ACTIVE", f"runtime version v1 settled {active['State']!r}, not ACTIVE"

    alias = core.create_runtime_alias(RuntimeName=runtime, Name="stable", RuntimeVersion="v1",
                                      Description="tracks the first published version")
    ctx.on_cleanup(_schedule_delete(
        lambda: core.get_runtime_alias(RuntimeName=runtime, Name="stable"),
        lambda: core.delete_runtime_alias(RuntimeName=runtime, Name="stable",
                                          RecoveryWindowInDays=7),
        "ResourceNotFoundException"))
    status = alias["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 201, f"CreateRuntimeAlias answered HTTP {status!r}, expected 201"
    echoed = {k: alias.get(k) for k in ("Name", "Arn", "RuntimeVersion", "RuntimeVersionArn",
                                        "Description")}
    assert echoed == {
        "Name": "stable",
        "Arn": f"{runtime_arn}/alias/stable",
        "RuntimeVersion": "v1",
        "RuntimeVersionArn": version["Arn"],
        "Description": "tracks the first published version",
    }, f"CreateRuntimeAlias returned {echoed!r}"
    assert alias["State"] in ("CREATING", "ACTIVE"), (
        f"a new alias reported State {alias['State']!r}, expected CREATING or ACTIVE")

    got = _wait_for(ctx, lambda: core.get_runtime_alias(RuntimeName=runtime, Name="stable"),
                    lambda a: a["State"] not in ("CREATING", "UPDATING"),
                    cap_s=_ALIAS_ACTIVE_TIMEOUT_S, what="alias stable to settle")
    assert got["State"] == "ACTIVE", f"alias stable settled {got['State']!r}, not ACTIVE"
    assert (got["Arn"], got["RuntimeVersion"], got["RuntimeVersionArn"]) == (
        alias["Arn"], "v1", version["Arn"]), (
        f"GetRuntimeAlias disagrees with the create: {got['Arn']!r} -> "
        f"{got['RuntimeVersion']!r} ({got['RuntimeVersionArn']!r})")

    pages = core.get_paginator("list_runtime_aliases").paginate(RuntimeName=runtime)
    listed_keys = ("Name", "Arn", "RuntimeVersion", "RuntimeVersionArn", "Description")
    mine = [{k: a.get(k) for k in listed_keys} for p in pages for a in p["Items"]]
    assert mine == [{k: echoed[k] for k in listed_keys}], (
        f"ListRuntimeAliases for the runtime returned {mine!r}, expected only the created alias")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
