"""smart-http-receive-pack-push-advances-branch-tip."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "smart-http-receive-pack-push-advances-branch-tip"
GROUP = "data-plane"
SERVICES = ["codecommit"]

_ZERO = "0" * 40
_ADVERT_TYPE = "application/x-git-receive-pack-advertisement"
_RESULT_TYPE = "application/x-git-receive-pack-result"


@tags("axis:happy-path", "concern:data-plane", "dp:native", "plane:data", "cap:c2")
def run(ctx) -> None:
    """Git smart HTTP on the repository's HTTPS clone URL advertises its refs, accepts a
    receive-pack creating a branch and then fast-forwarding it, and reports each ref ok;
    GetBranch, GetCommit and GetFile then serve exactly the commits and bytes that were pushed.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/setting-up-gc.html
    Reference: https://git-scm.com/docs/http-protocol
    """
    from fidelity_tests_runner import require_tools

    require_tools("git")
    cc = ctx.client("codecommit")
    iam = ctx.client("iam")

    repo = ctx.unique_name("sim2real-cc-rpush-")
    meta = cc.create_repository(
        repositoryName=repo, repositoryDescription="sim2real smart http push",
        tags={"sim2real": "cc-rpush"},
    )["repositoryMetadata"]
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))
    base = ctx.endpoint_url(meta["cloneUrlHttp"])
    user_name, password = _git_login(ctx, iam, meta["Arn"])

    work = tempfile.mkdtemp(prefix="sim2real-cc-rpush-")
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))
    local = os.path.join(work, "src")
    _local_git(work, "init", "--quiet", local)

    # The advertisement of an empty repository carries no ref, only the capabilities line.
    advert = _advertise(ctx, base, (user_name, password))
    assert advert.headers.get("Content-Type") == _ADVERT_TYPE, (
        f"info/refs Content-Type is {advert.headers.get('Content-Type')!r}, expected {_ADVERT_TYPE!r}"
    )
    lines = _pkt_lines(advert.content)
    assert lines[:2] == [b"# service=git-receive-pack\n", None], (
        f"info/refs did not open with the service announcement and a flush: {lines[:2]!r}"
    )
    refs, caps = _refs(lines[2:])
    assert refs == {}, f"an empty repository advertised refs {refs!r}"
    assert "report-status" in caps, f"the advertised capabilities lack report-status: {sorted(caps)!r}"

    first = _commit(local, "first.txt", b"created over smart http\n", "create main")
    result = _receive_pack(ctx, base, (user_name, password), local, _ZERO, first, "refs/heads/main")
    assert result == [b"unpack ok\n", b"ok refs/heads/main\n", None], (
        f"the receive-pack creating refs/heads/main reported {result!r}"
    )

    payload = "naïve — 2\n".encode("utf-8") + bytes(range(0, 256, 17))
    second = _commit(local, "second.bin", payload, "fast-forward main")
    advert = _advertise(ctx, base, (user_name, password))
    refs, _ = _refs(_pkt_lines(advert.content)[2:])
    assert refs == {"HEAD": first, "refs/heads/main": first}, (
        f"after the first push info/refs advertised {refs!r}; expected HEAD and main at the "
        f"pushed commit {first!r}"
    )
    result = _receive_pack(ctx, base, (user_name, password), local, first, second, "refs/heads/main")
    assert result == [b"unpack ok\n", b"ok refs/heads/main\n", None], (
        f"the fast-forward receive-pack reported {result!r}"
    )

    tip = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert tip == second, f"GetBranch(main) reports {tip!r}; the pushed tip is {second!r}"
    commit = cc.get_commit(repositoryName=repo, commitId=second)["commit"]
    assert commit["parents"] == [first], (
        f"GetCommit of the pushed tip lists parents {commit['parents']!r}, expected [{first!r}]"
    )
    tree = _local_git(local, "rev-parse", "HEAD^{tree}")
    assert commit["treeId"] == tree, f"GetCommit treeId {commit['treeId']!r} != pushed tree {tree!r}"
    got = cc.get_file(repositoryName=repo, commitSpecifier="main", filePath="second.bin")
    assert got["fileContent"] == payload, (
        f"GetFile(second.bin) returned {got['fileContent']!r}; the pushed bytes are {payload!r}"
    )
    root = cc.get_commit(repositoryName=repo, commitId=first)["commit"]
    assert root["parents"] == [], (
        f"GetCommit of the first pushed commit lists parents {root['parents']!r}, expected none"
    )
    got = cc.get_file(repositoryName=repo, commitSpecifier=first, filePath="first.txt")
    assert got["fileContent"] == b"created over smart http\n", (
        f"GetFile(first.txt) at the first commit returned {got['fileContent']!r}"
    )
    default = cc.get_repository(repositoryName=repo)["repositoryMetadata"].get("defaultBranch")
    assert default == "main", f"the first pushed branch did not become the default: {default!r}"


def _git_login(ctx, iam, repo_arn: str) -> tuple[str, str]:
    """A throwaway IAM user allowed to pull and push the one repository, and its HTTPS Git login."""
    user = ctx.unique_name("sim2real-cc-rpush-u-")
    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": "cc-rpush"}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["codecommit:GitPull", "codecommit:GitPush"],
                       "Resource": repo_arn}],
    }
    iam.put_user_policy(UserName=user, PolicyName="git-over-https", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=user, PolicyName="git-over-https"), "NoSuchEntity"))
    cred = iam.create_service_specific_credential(
        UserName=user, ServiceName="codecommit.amazonaws.com")["ServiceSpecificCredential"]
    ctx.on_cleanup(_teardown(
        lambda cid=cred["ServiceSpecificCredentialId"]: iam.delete_service_specific_credential(
            UserName=user, ServiceSpecificCredentialId=cid),
        "NoSuchEntity"))
    return cred["ServiceUserName"], cred["ServicePassword"]


def _advertise(ctx, base: str, auth) -> requests.Response:
    """GET info/refs for receive-pack, retried while a new Git login has not yet propagated."""
    url = f"{base}/info/refs?service=git-receive-pack"
    delay = 2.0
    for _ in range(9):
        resp = requests.get(url, auth=auth, verify=ctx.http_verify, timeout=60)
        # IAM reports no condition for a usable service-specific credential; first use is the probe.
        if resp.status_code not in (401, 403):
            break
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    assert resp.status_code == 200, (
        f"info/refs?service=git-receive-pack answered {resp.status_code}: {resp.text[:300]!r}"
    )
    return resp


def _receive_pack(ctx, base, auth, local, old, new, ref) -> list:
    """POST one ref update and the pack of the objects between ``old`` and ``new``."""
    revs = f"{new}\n" if old == _ZERO else f"{new}\n^{old}\n"
    pack = subprocess.run(["git", "-C", local, "pack-objects", "--revs", "--stdout", "-q"],
                          input=revs.encode(), capture_output=True, timeout=60, env=_hermetic())
    assert pack.returncode == 0, f"git pack-objects failed: {pack.stderr[-300:]!r}"
    body = _pkt(f"{old} {new} {ref}\0report-status\n".encode()) + b"0000" + pack.stdout
    resp = requests.post(
        f"{base}/git-receive-pack", data=body, auth=auth, verify=ctx.http_verify, timeout=120,
        headers={"Content-Type": "application/x-git-receive-pack-request",
                 "Accept": _RESULT_TYPE},
    )
    assert resp.status_code == 200, f"git-receive-pack answered {resp.status_code}: {resp.text[:300]!r}"
    assert resp.headers.get("Content-Type") == _RESULT_TYPE, (
        f"git-receive-pack Content-Type is {resp.headers.get('Content-Type')!r}, expected {_RESULT_TYPE!r}"
    )
    return _pkt_lines(resp.content)


def _pkt(data: bytes) -> bytes:
    return f"{len(data) + 4:04x}".encode() + data


def _pkt_lines(raw: bytes) -> list:
    """Split a pkt-line stream; a flush packet is ``None``."""
    out, i = [], 0
    while i < len(raw):
        size = int(raw[i:i + 4], 16)
        out.append(None if size == 0 else raw[i + 4:i + size])
        i += 4 if size == 0 else size
    return out


def _refs(lines: list) -> tuple[dict, set]:
    """Refs and capabilities of a ref advertisement after its service header."""
    refs, caps = {}, set()
    for n, line in enumerate(lines):
        if line is None:
            break
        text = line.decode().rstrip("\n")
        if n == 0:
            text, _, cap_text = text.partition("\0")
            caps = set(cap_text.split())
        sha, _, name = text.partition(" ")
        if name != "capabilities^{}":
            refs[name] = sha
    return refs, caps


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


def _commit(local: str, name: str, content: bytes, message: str) -> str:
    with open(os.path.join(local, name), "wb") as fh:
        fh.write(content)
    _local_git(local, "add", name)
    _local_git(local, "commit", "-q", "-m", message)
    return _local_git(local, "rev-parse", "HEAD")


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
