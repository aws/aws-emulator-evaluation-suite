"""create-function-naming-missing-runtime-alias-rejected."""
from __future__ import annotations

import base64
import io
import json
import re
import shutil
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "create-function-naming-missing-runtime-alias-rejected"
GROUP = "customer-managed-runtimes"
SERVICES = ["lambda"]

# AWS-published OS-only Lambda base image, pinned by digest.
_OS_ONLY_BASE = (
    "public.ecr.aws/lambda/provided:al2023"
    "@sha256:22bf663c42c601e43a2bbf21f0f73710494e23447c391fa695908296dc6c9f54"
)
_RUNTIME_BOOTSTRAP = "#!/bin/sh\n# A runtime image for function configuration only.\nexit 0\n"
_PENDING = ("PENDING_DELETION", "DELETING")


def _left(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 60.0))


def _until(ctx, read, ok, cap: float, what: str):
    """Read until ``ok`` holds, sleeping 2 s between reads; raise naming ``what`` at the deadline."""
    end = time.monotonic() + _left(ctx, cap)
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > end:
            raise AssertionError(f"timed out waiting for {what}; last read {got!r}")
        time.sleep(2)


def _gone_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _retire(read, delete):
    """Schedule a runtime resource for deletion unless a read shows it already scheduled."""

    def run_undo() -> None:
        try:
            if read()["State"] in _PENDING:
                return
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _run(ctx, env, argv, cap: float, stdin: str | None = None) -> None:
    r = subprocess.run(argv, env=env, input=stdin, capture_output=True, text=True,
                       timeout=_left(ctx, cap))
    assert r.returncode == 0, f"{argv[:2]!r} exited {r.returncode}: {(r.stdout + r.stderr)[-800:]!r}"


def _runtime_image(ctx, runtime: str) -> str:
    """Push a runtime image built from the OS-only base to a repository only ``runtime`` reads."""
    require_tools("docker")
    ecr = ctx.client("ecr")
    scratch = Path(tempfile.mkdtemp(prefix="sim2real-cmr-blk-"))
    ctx.on_cleanup(lambda: shutil.rmtree(scratch, ignore_errors=True))
    env = ctx.subprocess_env()
    if not env.get("DOCKER_CONFIG"):
        (scratch / "docker").mkdir(mode=0o700)
        env["DOCKER_CONFIG"] = str(scratch / "docker")
    repo_name = ctx.unique_name("sim2real-cmr-blk-")
    repo = ecr.create_repository(repositoryName=repo_name,
                                 tags=[{"Key": "sim2real", "Value": CHECK}])["repository"]
    ctx.on_cleanup(_gone_ok(lambda: ecr.delete_repository(repositoryName=repo_name, force=True),
                            "RepositoryNotFoundException"))
    partition = repo["repositoryArn"].split(":")[1]
    ecr.set_repository_policy(repositoryName=repo_name, policyText=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "LambdaReadsRuntimeImage",
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:DescribeImages"],
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn":
                            f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:runtime/{runtime}"},
            },
        }],
    }))
    build = scratch / "build"
    build.mkdir()
    (build / "bootstrap").write_text(_RUNTIME_BOOTSTRAP)
    (build / "bootstrap").chmod(0o755)
    (build / "Dockerfile").write_text(
        f"FROM {_OS_ONLY_BASE}\nCOPY bootstrap /var/runtime/bootstrap\n")
    token = ecr.get_authorization_token()["authorizationData"][0]
    password = base64.b64decode(token["authorizationToken"]).decode().split(":", 1)[1]
    registry = urlsplit(ctx.endpoint_url(token["proxyEndpoint"])).netloc
    _run(ctx, env, ["docker", "login", "--username", "AWS", "--password-stdin", registry],
         120, stdin=password)
    tag = f"{registry}/{repo_name}:r1"
    ctx.on_cleanup(lambda: _drop_local(env, tag))
    _run(ctx, env, ["docker", "build", "--platform", "linux/amd64", "-t", tag, str(build)], 600)
    _run(ctx, env, ["docker", "push", tag], 600)
    return f"{repo['repositoryUri']}:r1"


def _drop_local(env, tag: str) -> None:
    r = subprocess.run(["docker", "image", "rm", "-f", tag], env=env, capture_output=True,
                       text=True, timeout=120)
    if r.returncode != 0 and "No such image" not in r.stderr:
        raise RuntimeError(f"removing local image {tag!r} exited {r.returncode}: {r.stderr[-300:]!r}")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("function.sh", "echo handled\n")
    return buf.getvalue()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _settled(lam, name: str) -> dict:
    cfg = lam.get_function_configuration(FunctionName=name)
    return cfg if cfg.get("State") != "Pending" and cfg.get("LastUpdateStatus") != "InProgress" \
        else {}




def _exec_role(ctx, iam) -> str:
    """An execution role with no permissions, trusted by Lambda and deleted at the end."""
    name = ctx.unique_name("sim2real-cmr-role-")
    arn = iam.create_role(RoleName=name, Tags=[{"Key": "sim2real", "Value": CHECK}],
                          AssumeRolePolicyDocument=json.dumps({
                              "Version": "2012-10-17",
                              "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                             "Principal": {"Service": "lambda.amazonaws.com"}}],
                          }))["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _new_function(lam, spec: dict) -> dict:
    """CreateFunction, retried only while a new role has not reached Lambda yet."""
    for attempt in range(10):
        try:
            return lam.create_function(**spec)
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" \
                    or "cannot be assumed" not in msg or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _spec(fn: str, role_arn: str, runtime_ref: str, alias: str) -> dict:
    return {"FunctionName": fn, "Runtime": "custom", "Role": role_arn,
            "Handler": "function.handler", "Code": {"ZipFile": _zip()}, "Timeout": 10,
            "Tags": {"sim2real": CHECK},
            "RuntimeConfig": {"RuntimeArn": runtime_ref, "RuntimeAlias": alias}}


def _published_runtime(ctx, core, runtime: str, lifecycle: dict | None = None) -> str:
    """Create ``runtime`` with an ACTIVE version r1 and return its ARN."""
    image_uri = _runtime_image(ctx, runtime)
    extra = {"ReleaseLifecycle": lifecycle} if lifecycle else {}
    made = core.create_runtime(Name=runtime, Description="block date runtime",
                               Tags={"sim2real": CHECK}, **extra)
    ctx.on_cleanup(_retire(lambda: core.get_runtime(RuntimeName=runtime),
                           lambda: core.delete_runtime(RuntimeName=runtime,
                                                       RecoveryWindowInDays=7)))
    arn = made["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:lambda:{re.escape(ctx.region)}:{ctx.account}:runtime/"
                        rf"{re.escape(runtime)}", arn), (
        f"CreateRuntime returned Arn {arn!r}, not this account's runtime ARN")
    core.create_runtime_version(RuntimeName=runtime, Name="r1", ImageUri=image_uri)
    ctx.on_cleanup(_retire(lambda: core.get_runtime_version(RuntimeName=runtime, Name="r1"),
                           lambda: core.delete_runtime_version(RuntimeName=runtime, Name="r1",
                                                               RecoveryWindowInDays=7)))
    ver = _until(ctx, lambda: core.get_runtime_version(RuntimeName=runtime, Name="r1"),
                 lambda v: v["State"] in ("ACTIVE", "FAILED"), 900, "runtime version r1")
    assert ver["State"] == "ACTIVE", f"runtime version r1 settled {ver['State']!r}, not ACTIVE"
    return arn


def _alias(ctx, core, runtime: str, name: str, lifecycle: dict | None) -> dict:
    """Create alias ``name`` on version r1 and return it once ACTIVE."""
    extra = {"ReleaseLifecycle": lifecycle} if lifecycle else {}
    core.create_runtime_alias(RuntimeName=runtime, Name=name, RuntimeVersion="r1", **extra)
    ctx.on_cleanup(_retire(lambda: core.get_runtime_alias(RuntimeName=runtime, Name=name),
                           lambda: core.delete_runtime_alias(RuntimeName=runtime, Name=name,
                                                             RecoveryWindowInDays=7)))
    got = _until(ctx, lambda: core.get_runtime_alias(RuntimeName=runtime, Name=name),
                 lambda a: a["State"] not in ("CREATING", "UPDATING"), 300, f"alias {name}")
    assert got["State"] == "ACTIVE", f"alias {name} settled {got['State']!r}, not ACTIVE"
    return got


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "dp:native",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateFunction naming a runtime alias the runtime does not have is refused and creates
    nothing; the identical create naming an existing alias succeeds and reads it back.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/cmr-using.html
    """
    lam = ctx.client("lambda")
    core = ctx.client("lambda-core")
    runtime = ctx.unique_name("sim2real-cmr-na-").lower()
    runtime_arn = _published_runtime(ctx, core, runtime)
    _alias(ctx, core, runtime, "live", None)
    role_arn = _exec_role(ctx, ctx.client("iam"))

    fn = ctx.unique_name("sim2real-cmr-na-")
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    got = _refusal(lambda: _new_function(lam, _spec(fn, role_arn, runtime_arn, "missing")))
    assert got == ("ResourceNotFoundException", "Runtime Alias not found"), (
        f"CreateFunction naming a missing alias answered {got!r}")
    partition = runtime_arn.split(":")[1]
    fn_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    absent = _refusal(lambda: lam.get_function(FunctionName=fn))
    assert absent == ("ResourceNotFoundException", f"Function not found: {fn_arn}"), (
        f"GetFunction of the refused function answered {absent!r}")

    spec = _spec(fn, role_arn, runtime_arn, "live")
    made = _new_function(lam, spec)
    assert made["RuntimeConfig"] == spec["RuntimeConfig"], (
        f"CreateFunction on alias live echoed {made.get('RuntimeConfig')!r}")
    read = _until(ctx, lambda: _settled(lam, fn), bool, 300, "the function to leave Pending")
    assert (read["State"], read["RuntimeConfig"]) == ("Active", spec["RuntimeConfig"]), (
        f"the function reads State {read['State']!r}, RuntimeConfig {read.get('RuntimeConfig')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
