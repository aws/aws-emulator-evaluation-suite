"""runtime-alias-update-repoints-to-a-second-version-and-frees-the-first."""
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

CHECK = "runtime-alias-update-repoints-to-a-second-version-and-frees-the-first"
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
    """UpdateRuntimeAlias moves an alias to a second ACTIVE version and replaces its description;
    reads follow the move, and the first version, refused deletion while aliased, may then be
    deleted.

    Reference: https://docs.aws.amazon.com/lambda/latest/lambda-core/API_UpdateRuntimeAlias.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/cmr-delete.html
    """
    core = ctx.client("lambda-core")
    runtime = ctx.unique_name("sim2real-cmr-")
    image_uri = _publish_image(ctx, runtime)

    runtime_arn = core.create_runtime(Name=runtime, Tags={"sim2real": CHECK})["Arn"]
    ctx.on_cleanup(_schedule_delete(
        lambda: core.get_runtime(RuntimeName=runtime),
        lambda: core.delete_runtime(RuntimeName=runtime, RecoveryWindowInDays=7),
        "ResourceNotFoundException"))
    assert re.fullmatch(_runtime_arn_re(ctx, runtime), runtime_arn), (
        f"CreateRuntime returned Arn {runtime_arn!r}, not this account and Region's ARN for the runtime")

    arns = {}
    for name in ("1.0", "1.1"):
        arns[name] = core.create_runtime_version(RuntimeName=runtime, Name=name,
                                                 ImageUri=image_uri)["Arn"]
        ctx.on_cleanup(_schedule_delete(
            lambda n=name: core.get_runtime_version(RuntimeName=runtime, Name=n),
            lambda n=name: core.delete_runtime_version(RuntimeName=runtime, Name=n,
                                                       RecoveryWindowInDays=7),
            "ResourceNotFoundException"))
        assert arns[name] == f"{runtime_arn}/version/{name}", (
            f"CreateRuntimeVersion {name} returned Arn {arns[name]!r}")
        done = _wait_for(ctx, lambda n=name: core.get_runtime_version(RuntimeName=runtime, Name=n),
                         lambda v: v["State"] in ("ACTIVE", "FAILED"),
                         cap_s=_VERSION_ACTIVE_TIMEOUT_S, what=f"runtime version {name} to settle")
        assert done["State"] == "ACTIVE", f"runtime version {name} settled {done['State']!r}"

    made = core.create_runtime_alias(RuntimeName=runtime, Name="prod", RuntimeVersion="1.0",
                                     Description="first release")
    ctx.on_cleanup(_schedule_delete(
        lambda: core.get_runtime_alias(RuntimeName=runtime, Name="prod"),
        lambda: core.delete_runtime_alias(RuntimeName=runtime, Name="prod",
                                          RecoveryWindowInDays=7),
        "ResourceNotFoundException"))
    before = _wait_for(ctx, lambda: core.get_runtime_alias(RuntimeName=runtime, Name="prod"),
                       lambda a: a["State"] == "ACTIVE", cap_s=_ALIAS_ACTIVE_TIMEOUT_S,
                       what="alias prod to become ACTIVE")

    try:
        held = core.delete_runtime_version(RuntimeName=runtime, Name="1.0", RecoveryWindowInDays=7)
    except ClientError as exc:
        held = exc.response
    refused = (held.get("Error", {}).get("Code"), held.get("Error", {}).get("Message"))
    assert refused == ("ResourceConflictException", "Delete aliases associated with the version !"), (
        f"deleting the version alias prod points at answered {refused!r}, expected the conflict")
    kept = core.get_runtime_version(RuntimeName=runtime, Name="1.0")["State"]
    assert kept == "ACTIVE", f"the aliased version is {kept!r} after its refused delete"

    moved = core.update_runtime_alias(RuntimeName=runtime, Name="prod", RuntimeVersion="1.1",
                                      Description="second release")
    status = moved["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"UpdateRuntimeAlias answered HTTP {status!r}, expected 200"
    echoed = {k: moved.get(k) for k in ("RuntimeName", "Name", "Arn", "RuntimeVersion",
                                        "RuntimeVersionArn", "Description")}
    assert echoed == {
        "RuntimeName": runtime,
        "Name": "prod",
        "Arn": made["Arn"],
        "RuntimeVersion": "1.1",
        "RuntimeVersionArn": arns["1.1"],
        "Description": "second release",
    }, f"UpdateRuntimeAlias returned {echoed!r}"
    assert moved["State"] in ("UPDATING", "ACTIVE"), (
        f"an updated alias reported State {moved['State']!r}, expected UPDATING or ACTIVE")

    after = _wait_for(ctx, lambda: core.get_runtime_alias(RuntimeName=runtime, Name="prod"),
                      lambda a: a["State"] not in ("CREATING", "UPDATING"),
                      cap_s=_ALIAS_ACTIVE_TIMEOUT_S, what="alias prod to settle after the update")
    read = {k: after.get(k) for k in ("State", "RuntimeVersion", "RuntimeVersionArn",
                                      "Description", "Created")}
    assert read == {"State": "ACTIVE", "RuntimeVersion": "1.1", "RuntimeVersionArn": arns["1.1"],
                    "Description": "second release", "Created": before["Created"]}, (
        f"GetRuntimeAlias after the update returned {read!r}")
    pages = core.get_paginator("list_runtime_aliases").paginate(RuntimeName=runtime)
    listed = [(a["Name"], a.get("RuntimeVersion")) for p in pages for a in p["Items"]]
    assert listed == [("prod", "1.1")], f"ListRuntimeAliases after the update returned {listed!r}"

    freed = core.delete_runtime_version(RuntimeName=runtime, Name="1.0", RecoveryWindowInDays=7)
    code = freed["ResponseMetadata"]["HTTPStatusCode"]
    assert code == 202, f"deleting the version the alias left answered HTTP {code!r}, expected 202"
    first = core.get_runtime_version(RuntimeName=runtime, Name="1.0")["State"]
    assert first == "PENDING_DELETION", f"the version the alias left is {first!r} after its delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
