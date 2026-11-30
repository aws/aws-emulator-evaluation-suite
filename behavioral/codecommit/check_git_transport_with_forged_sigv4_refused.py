"""git-transport-with-forged-sigv4-refused."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile

from fidelity_tests_runner import require_tools

from behavioral_harness import tags

CHECK = "git-transport-with-forged-sigv4-refused"
GROUP = "auth"
SERVICES = ["codecommit"]

# A documentation-placeholder access key and a syntactically valid but wrong secret: the
# credential helper signs SigV4 with these, so the signature it produces does not verify.
_FORGED_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
_FORGED_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


@tags("axis:rejection", "concern:negative-classes", "dp:native", "plane:data", "cap:unclassified")
def run(ctx) -> None:
    """A git clone whose `aws codecommit credential-helper` SigV4 signature is computed from
    wrong keys is refused, while the same clone with the caller's real credentials succeeds.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/temporary-access.html
    """
    require_tools("git", "aws")
    cc = ctx.client("codecommit")

    repo = ctx.unique_name("sim2real-behav-ccforge-")
    meta = cc.create_repository(repositoryName=repo)["repositoryMetadata"]
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))
    cc.put_file(
        repositoryName=repo,
        branchName="main",
        filePath="README.md",
        fileContent=b"seed\n",
        commitMessage="seed",
    )

    target_url, route_headers = ctx.endpoint_route(meta["cloneUrlHttp"])
    work = tempfile.mkdtemp(prefix="sim2real-ccforge-")
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))

    # NEGATIVE: the helper signs with wrong keys -> an invalid SigV4 -> refused.
    forged_env = dict(ctx.subprocess_env())
    forged_env["GIT_TERMINAL_PROMPT"] = "0"
    # Hermetic git: no user or system config, so no credential helper authenticates for us.
    forged_env["GIT_CONFIG_GLOBAL"] = os.devnull
    forged_env["GIT_CONFIG_NOSYSTEM"] = "1"
    forged_env["AWS_ACCESS_KEY_ID"] = _FORGED_ACCESS_KEY
    forged_env["AWS_SECRET_ACCESS_KEY"] = _FORGED_SECRET_KEY
    forged_env.pop("AWS_SESSION_TOKEN", None)
    forged = subprocess.run(
        _clone_cmd(target_url, os.path.join(work, "forged"), route_headers),
        capture_output=True,
        text=True,
        env=forged_env,
        timeout=120,
    )
    assert forged.returncode != 0, (
        "a git clone whose SigV4 was signed with wrong keys SUCCEEDED; it must be refused. "
        f"stderr={forged.stderr[-300:]!r}"
    )

    # POSITIVE CONTROL: the caller's real credentials sign a valid SigV4 -> clone succeeds.
    real_env = dict(ctx.subprocess_env())
    real_env["GIT_TERMINAL_PROMPT"] = "0"
    # Hermetic git: no user or system config, so no credential helper authenticates for us.
    real_env["GIT_CONFIG_GLOBAL"] = os.devnull
    real_env["GIT_CONFIG_NOSYSTEM"] = "1"
    real = subprocess.run(
        _clone_cmd(target_url, os.path.join(work, "real"), route_headers),
        capture_output=True,
        text=True,
        env=real_env,
        timeout=120,
    )
    assert real.returncode == 0, (
        f"the clone with real credentials exited {real.returncode}; stderr={real.stderr[-300:]!r}"
    )


def _clone_cmd(url: str, dest: str, route_headers: dict) -> list[str]:
    """A git clone that authenticates through the AWS CodeCommit credential helper."""
    cmd = [
        "git",
        "-c",
        "credential.helper=!aws codecommit credential-helper $@",
        "-c",
        "credential.UseHttpPath=true",
    ]
    if route_headers:
        cmd += ["-c", f"http.extraHeader=Host: {route_headers['Host']}"]
    cmd += ["clone", "--quiet", url, dest]
    return cmd


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
