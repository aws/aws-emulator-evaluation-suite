"""delete-runtime-alias-recovery-window-bounds-rejected."""
from __future__ import annotations

import base64
import json
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "delete-runtime-alias-recovery-window-bounds-rejected"
GROUP = "runtime-aliases"
SERVICES = ["lambda-core"]

# AWS-published OS-only Lambda base, pinned by digest.
_BASE_IMAGE = (
    "public.ecr.aws/lambda/provided:al2023"
    "@sha256:22bf663c42c601e43a2bbf21f0f73710494e23447c391fa695908296dc6c9f54"
)
_ENTRYPOINT = "#!/bin/sh\n# Placeholder runtime entry point; nothing invokes it.\nexit 0\n"
_ALIAS = "stable"
_VERSION = "2.0"
# Host and service clocks drift slightly; recovery windows are whole days.
_CLOCK_SLACK = timedelta(minutes=10)
_GONE = ("PENDING_DELETION", "DELETING")


def _cap(ctx, wanted_s: float) -> float:
    """``wanted_s`` bounded by the runner's remaining time, keeping room for cleanup."""
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 15.0))


def _poll(ctx, read, settled, *, wanted_s: float, label: str):
    """Read until ``settled(answer)`` holds; raise with the last answer when the time runs out."""
    deadline = time.monotonic() + _cap(ctx, wanted_s)
    while True:
        answer = read()
        if settled(answer):
            return answer
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out waiting for {label}; last answer {answer!r}")
        time.sleep(2)


def _when(stamp: str) -> datetime:
    """Parse an RFC 3339 UTC instant with up to nanosecond digits."""
    head, _, frac = stamp.rstrip("Z").partition(".")
    base = datetime.strptime(head, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return base + timedelta(microseconds=int((frac + "000000")[:6]))


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _retire(read, delete):
    """Cleanup that schedules a runtime resource for deletion unless it already is, or is gone."""

    def undo() -> None:
        try:
            if read()["State"] in _GONE:
                return
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _run_tool(ctx, env, argv, *, wanted_s: float, feed: str | None = None) -> None:
    """Run one container-tool command; a non-zero exit fails the check with its output."""
    done = subprocess.run(argv, env=env, input=feed, capture_output=True, text=True,
                          timeout=_cap(ctx, wanted_s))
    assert done.returncode == 0, (
        f"{argv[:2]!r} exited {done.returncode}: {(done.stdout + done.stderr)[-800:]!r}")


def _forget_local(env, ref: str) -> None:
    gone = subprocess.run(["docker", "image", "rm", "-f", ref], env=env, capture_output=True,
                          text=True, timeout=120)
    if gone.returncode != 0 and "No such image" not in gone.stderr:
        raise RuntimeError(f"removing local image {ref!r} exited {gone.returncode}: "
                           f"{gone.stderr[-400:]!r}")


def _drop_repo(ecr, name: str) -> None:
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


def _push_runtime_image(ctx, runtime_arn: str) -> str:
    """Build an image on the OS-only base into a repository only ``runtime_arn`` may read."""
    require_tools("docker")
    ecr = ctx.client("ecr")
    scratch = Path(tempfile.mkdtemp(prefix="sim2real-rtalias-"))
    ctx.on_cleanup(lambda: shutil.rmtree(scratch, ignore_errors=True))
    env = ctx.subprocess_env()
    if not env.get("DOCKER_CONFIG"):
        (scratch / "docker").mkdir(mode=0o700)
        env["DOCKER_CONFIG"] = str(scratch / "docker")
    daemon = subprocess.run(["docker", "info"], env=env, capture_output=True, text=True,
                            timeout=60)
    assert daemon.returncode == 0, f"container daemon unavailable: {daemon.stderr[-400:]!r}"

    repo_name = ctx.unique_name("sim2real-rtalias-img-")
    repo = ecr.create_repository(repositoryName=repo_name,
                                 tags=[{"Key": "sim2real", "Value": CHECK}])["repository"]
    ctx.on_cleanup(lambda n=repo_name: _drop_repo(ecr, n))
    ecr.set_repository_policy(repositoryName=repo_name, policyText=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "LambdaPullsForOneRuntime",
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                          "ArnLike": {"aws:SourceArn": runtime_arn}},
        }],
    }))

    context_dir = scratch / "image"
    context_dir.mkdir()
    (context_dir / "bootstrap").write_text(_ENTRYPOINT)
    (context_dir / "bootstrap").chmod(0o755)
    (context_dir / "Dockerfile").write_text(
        f"FROM {_BASE_IMAGE}\nCOPY bootstrap /var/runtime/bootstrap\n")

    token = ecr.get_authorization_token()["authorizationData"][0]
    password = base64.b64decode(token["authorizationToken"]).decode().split(":", 1)[1]
    registry = urlsplit(ctx.endpoint_url(token["proxyEndpoint"])).netloc
    _run_tool(ctx, env, ["docker", "login", "--username", "AWS", "--password-stdin", registry],
              wanted_s=120, feed=password)
    ref = f"{registry}/{repo_name}:r2"
    ctx.on_cleanup(lambda: _forget_local(env, ref))
    _run_tool(ctx, env, ["docker", "build", "--platform", "linux/amd64", "-t", ref,
                         str(context_dir)], wanted_s=600)
    _run_tool(ctx, env, ["docker", "push", ref], wanted_s=600)
    return f"{repo['repositoryUri']}:r2"


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "dp:native", "plane:control", "plane:data")
def run(ctx) -> None:
    """DeleteRuntimeAlias refuses a recovery window of 6 or 31 days and leaves the alias ACTIVE;
    30 and 7 days are accepted, each scheduling PendingDeletionAt that many days out.

    Reference: https://docs.aws.amazon.com/lambda/latest/lambda-core/API_DeleteRuntimeAlias.html
    """
    # The SDK refuses a window under 7 before sending; the service must refuse it as well.
    core = ctx.client("lambda-core", config=Config(parameter_validation=False))
    runtime = ctx.unique_name("sim2real-rtalias-")

    runtime_arn = core.create_runtime(Name=runtime, Tags={"sim2real": CHECK})["Arn"]
    ctx.on_cleanup(_retire(lambda: core.get_runtime(RuntimeName=runtime),
                           lambda: core.delete_runtime(RuntimeName=runtime,
                                                       RecoveryWindowInDays=7)))
    image_uri = _push_runtime_image(ctx, runtime_arn)

    core.create_runtime_version(RuntimeName=runtime, Name=_VERSION, ImageUri=image_uri)
    ctx.on_cleanup(_retire(
        lambda: core.get_runtime_version(RuntimeName=runtime, Name=_VERSION),
        lambda: core.delete_runtime_version(RuntimeName=runtime, Name=_VERSION,
                                            RecoveryWindowInDays=7)))
    version = _poll(ctx, lambda: core.get_runtime_version(RuntimeName=runtime, Name=_VERSION),
                    lambda v: v["State"] in ("ACTIVE", "FAILED"), wanted_s=900,
                    label=f"runtime version {_VERSION} to settle")
    assert version["State"] == "ACTIVE", f"runtime version settled as {version['State']!r}"

    core.create_runtime_alias(RuntimeName=runtime, Name=_ALIAS, RuntimeVersion=_VERSION)
    ctx.on_cleanup(_retire(
        lambda: core.get_runtime_alias(RuntimeName=runtime, Name=_ALIAS),
        lambda: core.delete_runtime_alias(RuntimeName=runtime, Name=_ALIAS,
                                          RecoveryWindowInDays=7)))

    def read_alias():
        return core.get_runtime_alias(RuntimeName=runtime, Name=_ALIAS)

    _poll(ctx, read_alias, lambda a: a["State"] == "ACTIVE", wanted_s=300,
          label="the alias to become ACTIVE")

    expected = {
        6: "1 validation error detected: Value '6' at 'recoveryWindowInDays' failed to satisfy "
           "constraint: Member must have value greater than or equal to 7",
        31: "1 validation error detected: Value '31' at 'recoveryWindowInDays' failed to satisfy "
            "constraint: Member must have value less than or equal to 30",
    }
    for days, message in expected.items():
        got = _refusal(lambda d=days: core.delete_runtime_alias(
            RuntimeName=runtime, Name=_ALIAS, RecoveryWindowInDays=d))
        assert got == ("ValidationException", message), (
            f"RecoveryWindowInDays={days} answered {got!r}")
        state = read_alias()["State"]
        assert state == "ACTIVE", f"the alias is {state!r} after the refused {days}-day delete"

    for days in (30, 7):
        before = datetime.now(timezone.utc)
        answer = core.delete_runtime_alias(RuntimeName=runtime, Name=_ALIAS,
                                           RecoveryWindowInDays=days)
        after = datetime.now(timezone.utc)
        status = answer["ResponseMetadata"]["HTTPStatusCode"]
        assert status == 202, f"a {days}-day delete answered HTTP {status!r}, expected 202"
        pending = _poll(ctx, read_alias, lambda a: a["State"] in _GONE, wanted_s=120,
                        label=f"the alias to be scheduled after the {days}-day delete")
        assert pending["State"] == "PENDING_DELETION", (
            f"the {days}-day delete left the alias {pending['State']!r}")
        due = pending.get("PendingDeletionAt")
        assert due is not None, f"a scheduled alias carries no PendingDeletionAt: {pending!r}"
        low = before + timedelta(days=days) - _CLOCK_SLACK
        high = after + timedelta(days=days) + _CLOCK_SLACK
        assert low <= _when(due) <= high, (
            f"a {days}-day window scheduled PendingDeletionAt {due!r}, outside {low} .. {high}")
        if days == 30:
            # Cancel the schedule so the shorter window can be applied to an ACTIVE alias.
            core.restore_runtime(RuntimeName=runtime, RuntimeAlias=_ALIAS)
            back = _poll(ctx, read_alias, lambda a: a["State"] == "ACTIVE", wanted_s=120,
                         label="the restored alias to be ACTIVE")
            assert "PendingDeletionAt" not in back, (
                f"a restored alias still reports PendingDeletionAt {back['PendingDeletionAt']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
