"""runtime-policy-deny-refuses-create-and-runtime-switch-not-code-update-rejected."""
from __future__ import annotations

import base64
import datetime
import io
import json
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

CHECK = "runtime-policy-deny-refuses-create-and-runtime-switch-not-code-update-rejected"
GROUP = "customer-managed-runtimes"
SERVICES = ["lambda"]

# AWS-published OS-only Lambda base, pinned by digest.
_BASE_IMAGE = (
    "public.ecr.aws/lambda/provided:al2023"
    "@sha256:22bf663c42c601e43a2bbf21f0f73710494e23447c391fa695908296dc6c9f54"
)
_ALIAS = "stable"
_GONE = ("PENDING_DELETION", "DELETING")


def _cap(ctx, want_s: float) -> float:
    """``want_s`` held under the time the runner has left, with room for teardown."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 30.0))


def _until(ctx, read, ok, *, want_s: float, label: str):
    """Read until ``ok(value)``; raise with the last value when the cap runs out."""
    stop = time.monotonic() + _cap(ctx, want_s)
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{label} never settled; last read {value!r}")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _ignore_missing(undo, *missing: str):
    """Teardown running ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _run(ctx, env, argv, *, want_s: float, feed: str | None = None) -> None:
    proc = subprocess.run(argv, env=env, input=feed, capture_output=True, text=True,
                          timeout=_cap(ctx, want_s))
    assert proc.returncode == 0, (
        f"{argv[0]} {argv[1]} exited {proc.returncode}: {(proc.stdout + proc.stderr)[-800:]!r}")


def _runtime_image(ctx, runtime: str) -> str:
    """Build an image from the pinned base with a check-written bootstrap and push it to a
    repository of this check that only this runtime may read; return its URI."""
    require_tools("docker")
    ecr = ctx.client("ecr")
    env = ctx.subprocess_env()
    scratch = Path(tempfile.mkdtemp(prefix="sim2real-rpd-"))
    ctx.on_cleanup(lambda: shutil.rmtree(scratch, ignore_errors=True))
    if not env.get("DOCKER_CONFIG"):
        (scratch / "docker").mkdir(mode=0o700)
        env["DOCKER_CONFIG"] = str(scratch / "docker")
    alive = subprocess.run(["docker", "info"], env=env, capture_output=True, text=True,
                           timeout=60)
    assert alive.returncode == 0, f"docker daemon unavailable: {alive.stderr[-400:]!r}"

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    repo_name = ctx.unique_name("sim2real-rpd-img-").lower()
    repo = ecr.create_repository(repositoryName=repo_name,
                                 tags=[{"Key": "sim2real", "Value": CHECK}])["repository"]
    ctx.on_cleanup(_ignore_missing(
        lambda n=repo_name: ecr.delete_repository(repositoryName=n, force=True),
        "RepositoryNotFoundException"))
    runtime_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:runtime/{runtime}"
    ecr.set_repository_policy(repositoryName=repo_name, policyText=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "LambdaPullsThisRuntimeOnly",
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:DescribeImages"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                          "ArnLike": {"aws:SourceArn": runtime_arn}},
        }],
    }))

    context_dir = scratch / "image"
    context_dir.mkdir()
    (context_dir / "bootstrap").write_text("#!/bin/sh\nexit 0\n")
    (context_dir / "bootstrap").chmod(0o755)
    (context_dir / "Dockerfile").write_text(
        f"FROM {_BASE_IMAGE}\nCOPY bootstrap /var/runtime/bootstrap\n")

    token = ecr.get_authorization_token()["authorizationData"][0]
    password = base64.b64decode(token["authorizationToken"]).decode().split(":", 1)[1]
    registry = urlsplit(ctx.endpoint_url(token["proxyEndpoint"])).netloc
    _run(ctx, env, ["docker", "login", "--username", "AWS", "--password-stdin", registry],
         want_s=120, feed=password)
    tag = f"{registry}/{repo_name}:r1"
    ctx.on_cleanup(lambda: _drop_local(env, tag))
    _run(ctx, env, ["docker", "build", "--platform", "linux/amd64", "-t", tag,
                    str(context_dir)], want_s=600)
    _run(ctx, env, ["docker", "push", tag], want_s=600)
    return f"{repo['repositoryUri']}:r1"


def _drop_local(env, tag: str) -> None:
    proc = subprocess.run(["docker", "image", "rm", "-f", tag], env=env, capture_output=True,
                          text=True, timeout=120)
    if proc.returncode != 0 and "No such image" not in proc.stderr:
        raise RuntimeError(f"local image {tag!r} was not removed: {proc.stderr[-400:]!r}")


def _scheduled_delete(read, delete, missing: str):
    """Teardown scheduling a runtime resource for deletion unless it already is."""

    def run_undo() -> None:
        try:
            if read()["State"] in _GONE:
                return
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return run_undo


def _zip(body: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("handler.sh", body)
    return buf.getvalue()


def _settled(ctx, lam, name: str) -> dict:
    """Configuration once the function is Active and its last update has finished."""
    cfg = _until(ctx, lambda: lam.get_function_configuration(FunctionName=name),
                 lambda c: c.get("State") in ("Active", "Failed", "Inactive")
                 and c.get("LastUpdateStatus") in (None, "Successful", "Failed"),
                 want_s=300, label=f"function {name}")
    assert cfg["State"] == "Active" and cfg.get("LastUpdateStatus") in (None, "Successful"), (
        f"function settled State={cfg.get('State')!r} LastUpdateStatus="
        f"{cfg.get('LastUpdateStatus')!r} reason={cfg.get('StateReasonCode')!r}")
    return cfg


def _create(ctx, lam, name: str, role_arn: str, runtime_config: dict) -> None:
    """CreateFunction on the alias, retried only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, Runtime="custom", RuntimeConfig=runtime_config,
                                Role=role_arn, Handler="handler.main", Architectures=["x86_64"],
                                Code={"ZipFile": _zip("first\n")}, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    else:
        raise AssertionError("the new execution role never became assumable by Lambda")
    ctx.on_cleanup(_ignore_missing(lambda: lam.delete_function(FunctionName=name),
                                   "ResourceNotFoundException"))


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:native",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """An explicit deny of lambda:AssociateRuntimeAlias in a runtime's resource policy refuses
    both CreateFunction on its alias and moving a function onto it, while a function already
    on the alias still takes updates; deleting the policy lets the same calls through.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/cmr-lifecycle.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/cmr-using.html
    """
    core = ctx.client("lambda-core")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    runtime = ctx.unique_name("sim2real-rpd-").lower()
    image_uri = _runtime_image(ctx, runtime)
    runtime_arn = core.create_runtime(Name=runtime, Tags={"sim2real": CHECK})["Arn"]
    ctx.on_cleanup(_scheduled_delete(
        lambda: core.get_runtime(RuntimeName=runtime),
        lambda: core.delete_runtime(RuntimeName=runtime, RecoveryWindowInDays=7),
        "ResourceNotFoundException"))
    _until(ctx, lambda: core.get_runtime(RuntimeName=runtime),
           lambda r: r.get("State") not in ("CREATING", "PENDING"),
           want_s=300, label="runtime")
    core.create_runtime_version(RuntimeName=runtime, Name="v1", ImageUri=image_uri)
    ctx.on_cleanup(_scheduled_delete(
        lambda: core.get_runtime_version(RuntimeName=runtime, Name="v1"),
        lambda: core.delete_runtime_version(RuntimeName=runtime, Name="v1",
                                            RecoveryWindowInDays=7),
        "ResourceNotFoundException"))
    version = _until(ctx, lambda: core.get_runtime_version(RuntimeName=runtime, Name="v1"),
                     lambda v: v["State"] in ("ACTIVE", "FAILED"), want_s=900,
                     label="runtime version v1")
    assert version["State"] == "ACTIVE", f"runtime version settled {version['State']!r}"
    core.create_runtime_alias(RuntimeName=runtime, Name=_ALIAS, RuntimeVersion="v1")
    ctx.on_cleanup(_scheduled_delete(
        lambda: core.get_runtime_alias(RuntimeName=runtime, Name=_ALIAS),
        lambda: core.delete_runtime_alias(RuntimeName=runtime, Name=_ALIAS,
                                          RecoveryWindowInDays=7),
        "ResourceNotFoundException"))
    _until(ctx, lambda: core.get_runtime_alias(RuntimeName=runtime, Name=_ALIAS),
           lambda a: a["State"] == "ACTIVE", want_s=300, label="runtime alias")

    role_name = ctx.unique_name("sim2real-rpd-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    runtime_config = {"RuntimeArn": runtime_arn, "RuntimeAlias": _ALIAS}
    onboard = ctx.unique_name("sim2real-rpd-fn-")
    _create(ctx, lam, onboard, role_arn, runtime_config)
    first = _settled(ctx, lam, onboard)
    plain = ctx.unique_name("sim2real-rpd-py-")
    lam.create_function(FunctionName=plain, Runtime="python3.13", Role=role_arn,
                        Handler="app.handler", Architectures=["x86_64"],
                        Code={"ZipFile": _zip("x\n")}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_ignore_missing(lambda: lam.delete_function(FunctionName=plain),
                                   "ResourceNotFoundException"))
    _settled(ctx, lam, plain)

    partition = runtime_arn.split(":")[1]
    deny = {"Version": "2012-10-17", "Statement": [{
        "Sid": "NoNewConsumers", "Effect": "Deny",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "lambda:AssociateRuntimeAlias",
        "Resource": [runtime_arn, f"{runtime_arn}/*"]}]}
    lam.put_resource_policy(ResourceArn=runtime_arn, Policy=json.dumps(deny))
    ctx.on_cleanup(_ignore_missing(lambda: lam.delete_resource_policy(ResourceArn=runtime_arn),
                                   "ResourceNotFoundException"))
    stored = json.loads(lam.get_resource_policy(ResourceArn=runtime_arn)["Policy"])
    assert [(x.get("Sid"), x.get("Effect")) for x in stored["Statement"]] == [
        ("NoNewConsumers", "Deny")], f"runtime policy reads back {stored!r}"

    caller = ctx.client("sts").get_caller_identity()["Arn"]
    denied = (
        "AccessDeniedException",
        f"User: {caller} is not authorized to perform: lambda:AssociateRuntimeAlias on "
        f"resource: {runtime_arn}/alias/{_ALIAS} with an explicit deny in a resource-based "
        "policy",
    )
    def create_on_alias(name: str):
        return lam.create_function(
            FunctionName=name, Runtime="custom", RuntimeConfig=runtime_config,
            Role=role_arn, Handler="handler.main", Architectures=["x86_64"],
            Code={"ZipFile": _zip("new\n")}, Tags={"sim2real": CHECK})

    def switch_plain():
        return lam.update_function_configuration(
            FunctionName=plain, Runtime="custom", RuntimeConfig=runtime_config,
            Handler="handler.main")

    for attempt in range(6):
        newcomer = ctx.unique_name("sim2real-rpd-fn-")
        # Registered first: a create accepted before the policy reaches every reader still
        # leaves a function to delete.
        ctx.on_cleanup(_ignore_missing(lambda n=newcomer: lam.delete_function(FunctionName=n),
                                       "ResourceNotFoundException"))
        try:
            create_on_alias(newcomer)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        time.sleep(min(2 ** attempt, 10))
    else:
        raise AssertionError("CreateFunction was never refused under the runtime policy deny")
    assert got == denied, f"CreateFunction on the denied alias: {got!r}"
    got = _refusal(switch_plain)
    assert got == denied, f"switching a function onto the denied alias: {got!r}"
    missing = _refusal(lambda: lam.get_function(FunctionName=newcomer))
    assert missing[0] == "ResourceNotFoundException", f"refused function reads {missing!r}"
    still_python = lam.get_function_configuration(FunctionName=plain)
    assert still_python.get("Runtime") == "python3.13" and not still_python.get("RuntimeConfig"), (
        f"refused switch left Runtime={still_python.get('Runtime')!r} "
        f"RuntimeConfig={still_python.get('RuntimeConfig')!r}")

    # A function already on the alias is not re-authorized for code or other settings.
    lam.update_function_code(FunctionName=onboard, ZipFile=_zip("second\n"))
    coded = _settled(ctx, lam, onboard)
    assert coded["CodeSha256"] != first["CodeSha256"], (
        "UpdateFunctionCode under the deny left CodeSha256 unchanged")
    lam.update_function_configuration(FunctionName=onboard, Description="still-served")
    assert _settled(ctx, lam, onboard)["Description"] == "still-served", (
        "UpdateFunctionConfiguration of another setting under the deny was not applied")

    # Removing the policy lets the identical create and switch through.
    lam.delete_resource_policy(ResourceArn=runtime_arn)
    gone = _refusal(lambda: lam.get_resource_policy(ResourceArn=runtime_arn))
    assert gone[0] == "ResourceNotFoundException", f"deleted runtime policy reads {gone!r}"
    for attempt in range(8):
        try:
            create_on_alias(newcomer)
            break
        except ClientError as exc:
            # The removed deny may take a moment to stop applying.
            if (exc.response["Error"]["Code"], exc.response["Error"].get("Message")) != denied:
                raise
            time.sleep(min(2 ** attempt, 10))
    else:
        raise AssertionError("CreateFunction stayed denied after the runtime policy was deleted")
    made = _settled(ctx, lam, newcomer)
    assert made.get("RuntimeConfig") == runtime_config, (
        f"function created after the deny was lifted reads {made.get('RuntimeConfig')!r}")
    switch_plain()
    switched = _settled(ctx, lam, plain)
    assert (switched.get("Runtime"), switched.get("RuntimeConfig")) == ("custom", runtime_config), (
        f"switched function reads Runtime={switched.get('Runtime')!r} "
        f"RuntimeConfig={switched.get('RuntimeConfig')!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
