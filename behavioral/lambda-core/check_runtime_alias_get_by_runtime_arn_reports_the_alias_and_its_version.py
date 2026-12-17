"""runtime-alias-get-by-runtime-arn-reports-the-alias-and-its-version."""
from __future__ import annotations

import base64
import json
import re
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "runtime-alias-get-by-runtime-arn-reports-the-alias-and-its-version"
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


def _instant(text, member: str) -> datetime:
    """Parse a timestamp string member as an ISO 8601 instant that names its UTC offset."""
    assert isinstance(text, str), f"{member} is {text!r}, not a timestamp string"
    when = datetime.fromisoformat(text.replace("Z", "+00:00"))
    assert when.tzinfo is not None, f"{member} {text!r} carries no UTC offset"
    return when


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
    """GetRuntimeAlias answers the same alias whether the runtime is named or given by ARN:
    its ARN, target version, description, ACTIVE state, timestamps and version compatibility.

    Reference: https://docs.aws.amazon.com/lambda/latest/lambda-core/API_GetRuntimeAlias.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/cmr-versions.html
    """
    started = datetime.now(timezone.utc)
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

    version_arn = core.create_runtime_version(RuntimeName=runtime, Name="r1",
                                              ImageUri=image_uri)["Arn"]
    ctx.on_cleanup(_schedule_delete(
        lambda: core.get_runtime_version(RuntimeName=runtime, Name="r1"),
        lambda: core.delete_runtime_version(RuntimeName=runtime, Name="r1",
                                            RecoveryWindowInDays=7),
        "ResourceNotFoundException"))
    assert version_arn == f"{runtime_arn}/version/r1", (
        f"CreateRuntimeVersion returned Arn {version_arn!r}, expected the runtime ARN + /version/r1")
    version = _wait_for(ctx, lambda: core.get_runtime_version(RuntimeName=runtime, Name="r1"),
                        lambda v: v["State"] in ("ACTIVE", "FAILED"),
                        cap_s=_VERSION_ACTIVE_TIMEOUT_S, what="runtime version r1 to settle")
    assert version["State"] == "ACTIVE", f"runtime version r1 settled {version['State']!r}"

    made = core.create_runtime_alias(RuntimeName=runtime, Name="current", RuntimeVersion="r1",
                                     Description="read back by name and by runtime ARN")
    ctx.on_cleanup(_schedule_delete(
        lambda: core.get_runtime_alias(RuntimeName=runtime, Name="current"),
        lambda: core.delete_runtime_alias(RuntimeName=runtime, Name="current",
                                          RecoveryWindowInDays=7),
        "ResourceNotFoundException"))
    assert made["Arn"] == f"{runtime_arn}/alias/current", (
        f"CreateRuntimeAlias returned Arn {made['Arn']!r}, expected the runtime ARN + /alias/current")

    by_name = _wait_for(ctx, lambda: core.get_runtime_alias(RuntimeName=runtime, Name="current"),
                        lambda a: a["State"] not in ("CREATING", "UPDATING"),
                        cap_s=_ALIAS_ACTIVE_TIMEOUT_S, what="alias current to settle")
    keys = ("Name", "Arn", "RuntimeVersion", "RuntimeVersionArn", "State", "Description",
            "Compatibility")
    seen = {k: by_name.get(k) for k in keys}
    assert seen == {
        "Name": "current",
        "Arn": made["Arn"],
        "RuntimeVersion": "r1",
        "RuntimeVersionArn": version_arn,
        "State": "ACTIVE",
        "Description": "read back by name and by runtime ARN",
        "Compatibility": version["Compatibility"],
    }, f"GetRuntimeAlias by name returned {seen!r}; version compatibility {version.get('Compatibility')!r}"
    compat = by_name.get("Compatibility") or {}
    assert (compat.get("Architectures"), compat.get("IntegrationModels")) == (
        ["x86_64"], ["RuntimeAPI"]), (
        f"an alias of a version built for linux/amd64 reported Compatibility {compat!r}")
    assert compat.get("ManagedInstances") in ("Supported", "NotSupported"), (
        f"Compatibility.ManagedInstances is {compat.get('ManagedInstances')!r}")
    stamps = {k: _instant(by_name.get(k), k) for k in ("Created", "LastModified")}
    now = datetime.now(timezone.utc)
    assert started - timedelta(minutes=5) <= stamps["Created"] <= stamps["LastModified"], (
        f"Created {by_name['Created']!r} and LastModified {by_name['LastModified']!r} do not "
        f"follow the check's start {started.isoformat()!r} in order")
    assert stamps["LastModified"] <= now + timedelta(minutes=5), (
        f"LastModified {by_name['LastModified']!r} is later than the read at {now.isoformat()!r}")
    assert "PendingDeletionAt" not in by_name, (
        f"an ACTIVE alias reported PendingDeletionAt {by_name['PendingDeletionAt']!r}")

    by_arn = core.get_runtime_alias(RuntimeName=runtime_arn, Name="current")
    other = {k: by_arn.get(k) for k in keys + ("Created", "LastModified")}
    seen.update(Created=by_name["Created"], LastModified=by_name["LastModified"])
    assert other == seen, f"GetRuntimeAlias by runtime ARN returned {other!r}, by name {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
