"""smart-http-receive-pack-without-valid-login-rejected."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from xml.etree import ElementTree

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "smart-http-receive-pack-without-valid-login-rejected"
GROUP = "auth"
SERVICES = ["codecommit"]

_ZERO = "0" * 40
_RESULT_TYPE = "application/x-git-receive-pack-result"


@tags("axis:rejection", "concern:negative-classes", "concern:data-plane", "dp:native",
      "plane:data", "cap:c1")
def run(ctx) -> None:
    """Git smart HTTP refuses ref discovery and a receive-pack sent with no login or a wrong
    password, and no branch is created; the identical receive-pack with the user's HTTPS Git
    login is accepted and the new branch then reads back at the pushed commit.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/setting-up-gc.html
    Reference: https://git-scm.com/docs/http-protocol
    """
    from fidelity_tests_runner import require_tools

    require_tools("git")
    cc = ctx.client("codecommit")
    iam = ctx.client("iam")

    repo = ctx.unique_name("sim2real-cc-rauth-")
    meta = cc.create_repository(
        repositoryName=repo, repositoryDescription="sim2real smart http login",
        tags={"sim2real": "cc-rauth"},
    )["repositoryMetadata"]
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))
    seeded = cc.put_file(repositoryName=repo, branchName="main", filePath="seed.txt",
                         fileContent=b"seeded through PutFile\n", commitMessage="seed")["commitId"]
    base = ctx.endpoint_url(meta["cloneUrlHttp"])
    login = _git_login(ctx, iam, meta["Arn"])

    # Control: the valid login discovers main at the seeded commit (and has propagated).
    advert = _discover(ctx, base, login)
    assert advert.status_code == 200, (
        f"info/refs with the valid login answered {advert.status_code}: {advert.text[:300]!r}"
    )
    assert f"{seeded} refs/heads/main".encode() in advert.content, (
        f"info/refs with the valid login does not advertise main at the seeded commit: "
        f"{advert.content[:400]!r}"
    )

    work = tempfile.mkdtemp(prefix="sim2real-cc-rauth-")
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))
    local = os.path.join(work, "src")
    _local_git(work, "init", "--quiet", local)
    with open(os.path.join(local, "feature.txt"), "wb") as fh:
        fh.write(b"pushed onto a new branch\n")
    _local_git(local, "add", "feature.txt")
    _local_git(local, "commit", "-q", "-m", "feature branch")
    new = _local_git(local, "rev-parse", "HEAD")
    body = _push_body(local, new, "refs/heads/feature")

    anonymous = requests.get(f"{base}/info/refs?service=git-receive-pack",
                             verify=ctx.http_verify, timeout=60)
    _assert_refused(anonymous, 401, "NotAuthorizedException", "SPNEGO token required",
                    "info/refs with no login")
    assert anonymous.headers.get("WWW-Authenticate") == 'Basic realm=""', (
        f"the 401 challenge is {anonymous.headers.get('WWW-Authenticate')!r}"
    )

    _assert_refused(_post(ctx, base, body, None), 401, "NotAuthorizedException",
                    "SPNEGO token required", "git-receive-pack with no login")
    wrong = (login[0], login[1][:-1] + ("A" if login[1][-1] != "A" else "B"))
    _assert_refused(
        requests.get(f"{base}/info/refs?service=git-receive-pack", auth=wrong,
                     verify=ctx.http_verify, timeout=60),
        403, "UnrecognizedClientException",
        "The security token included in the request is invalid.",
        "info/refs with a wrong password")
    _assert_refused(_post(ctx, base, body, wrong), 403, "UnrecognizedClientException",
                    "The security token included in the request is invalid.",
                    "git-receive-pack with a wrong password")

    got = _error(lambda: cc.get_branch(repositoryName=repo, branchName="feature"))
    assert got == ("BranchDoesNotExistException", ""), (
        f"GetBranch(feature) after the refused pushes gave {got!r}"
    )
    tip = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert tip == seeded, f"main moved to {tip!r} after refused pushes; seeded {seeded!r}"

    accepted = _post(ctx, base, body, login)
    assert accepted.status_code == 200, (
        f"the identical receive-pack with the valid login answered {accepted.status_code}: "
        f"{accepted.text[:300]!r}"
    )
    assert accepted.headers.get("Content-Type") == _RESULT_TYPE, (
        f"accepted receive-pack Content-Type {accepted.headers.get('Content-Type')!r}"
    )
    assert _pkt_lines(accepted.content) == [b"unpack ok\n", b"ok refs/heads/feature\n", None], (
        f"the accepted receive-pack reported {_pkt_lines(accepted.content)!r}"
    )
    tip = cc.get_branch(repositoryName=repo, branchName="feature")["branch"]["commitId"]
    assert tip == new, f"GetBranch(feature) reports {tip!r}; the accepted push carried {new!r}"


def _assert_refused(resp: requests.Response, status: int, code: str, message: str,
                    what: str) -> None:
    """The refusal's status, and the error element and message of its XML body, exactly."""
    assert resp.status_code == status, (
        f"{what} answered {resp.status_code} (expected {status}); headers "
        f"{dict(resp.headers)!r} body {resp.content[:300]!r}"
    )
    assert resp.headers.get("Content-Type") == "text/xml", (
        f"{what} answered Content-Type {resp.headers.get('Content-Type')!r}, expected 'text/xml'"
    )
    root = ElementTree.fromstring(resp.content)
    got = (root.tag, root.findtext("Message"))
    assert got == (code, message), (
        f"{what} answered error {got!r}, expected {(code, message)!r}; headers "
        f"{dict(resp.headers)!r}"
    )


def _git_login(ctx, iam, repo_arn: str) -> tuple[str, str]:
    """A throwaway IAM user allowed to pull and push the one repository, and its HTTPS Git login."""
    user = ctx.unique_name("sim2real-cc-rauth-u-")
    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": "cc-rauth"}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    doc = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["codecommit:GitPull", "codecommit:GitPush"],
        "Resource": repo_arn}]})
    iam.put_user_policy(UserName=user, PolicyName="repo-git-access", PolicyDocument=doc)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=user, PolicyName="repo-git-access"), "NoSuchEntity"))
    cred = iam.create_service_specific_credential(
        UserName=user, ServiceName="codecommit.amazonaws.com")["ServiceSpecificCredential"]
    ctx.on_cleanup(_teardown(
        lambda cid=cred["ServiceSpecificCredentialId"]: iam.delete_service_specific_credential(
            UserName=user, ServiceSpecificCredentialId=cid),
        "NoSuchEntity"))
    return cred["ServiceUserName"], cred["ServicePassword"]


def _discover(ctx, base: str, login) -> requests.Response:
    """info/refs with ``login``, retried while the new login has not propagated (no IAM signal)."""
    delay = 2.0
    for _ in range(9):
        resp = requests.get(f"{base}/info/refs?service=git-receive-pack", auth=login,
                            verify=ctx.http_verify, timeout=60)
        if resp.status_code not in (401, 403):
            return resp
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    return resp


def _push_body(local: str, new: str, ref: str) -> bytes:
    """A receive-pack request creating ``ref`` at ``new``, with the pack of every object."""
    pack = subprocess.run(["git", "-C", local, "pack-objects", "--revs", "--stdout", "-q"],
                          input=f"{new}\n".encode(), capture_output=True, timeout=60,
                          env=_hermetic())
    assert pack.returncode == 0, f"git pack-objects failed: {pack.stderr[-300:]!r}"
    command = f"{_ZERO} {new} {ref}\0report-status\n".encode()
    return f"{len(command) + 4:04x}".encode() + command + b"0000" + pack.stdout


def _post(ctx, base: str, body: bytes, login) -> requests.Response:
    return requests.post(
        f"{base}/git-receive-pack", data=body, auth=login, verify=ctx.http_verify, timeout=120,
        headers={"Content-Type": "application/x-git-receive-pack-request", "Accept": _RESULT_TYPE},
    )


def _pkt_lines(raw: bytes) -> list:
    """The packets of a pkt-line stream, a flush as ``None``."""
    out, i = [], 0
    while i < len(raw):
        size = int(raw[i:i + 4], 16)
        out.append(None if size == 0 else raw[i + 4:i + size])
        i += 4 if size == 0 else size
    return out


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _hermetic() -> dict:
    """Environment for local-only git: no user or system config, fixed identity."""
    return {"PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": tempfile.gettempdir(),
            "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "sim2real", "GIT_AUTHOR_EMAIL": "sim2real@example.com",
            "GIT_COMMITTER_NAME": "sim2real", "GIT_COMMITTER_EMAIL": "sim2real@example.com"}


def _local_git(cwd: str, *args: str) -> str:
    r = subprocess.run(["git", "-C", cwd, *args], capture_output=True, text=True, timeout=60,
                       env=_hermetic())
    assert r.returncode == 0, f"local git {args[0]} failed: {r.stderr[-300:]!r}"
    return r.stdout.strip()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
