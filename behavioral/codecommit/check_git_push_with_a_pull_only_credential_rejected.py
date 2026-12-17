"""git-push-with-a-pull-only-credential-rejected."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from urllib.parse import quote

import requests
from botocore.exceptions import ClientError
from fidelity_tests_runner import require_tools

from behavioral_harness import tags

CHECK = "git-push-with-a-pull-only-credential-rejected"
GROUP = "auth"
SERVICES = ["codecommit"]

_POLICY = "git-transport-scope"
_RECEIVE_ADVERT = "application/x-git-receive-pack-advertisement"


@tags("axis:rejection", "concern:negative-classes", "concern:data-plane", "dp:native",
      "plane:data", "cap:c7")
def run(ctx) -> None:
    """A git credential whose user may only GitPull clones the repository but is refused push ref
    discovery and a git push, leaving the branch tip unmoved; granting GitPush lets the same push land.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/auth-and-access-control-permissions-reference.html
    """
    require_tools("git")
    cc = ctx.client("codecommit")
    iam = ctx.client("iam")

    repo = ctx.unique_name("sim2real-ccpullonly-")
    meta = cc.create_repository(
        repositoryName=repo, repositoryDescription="sim2real pull-only git credential",
        tags={"sim2real": "ccpullonly"},
    )["repositoryMetadata"]
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))
    repo_arn = meta["Arn"]
    base = ctx.endpoint_url(meta["cloneUrlHttp"])
    seed = cc.put_file(
        repositoryName=repo, branchName="main", filePath="seed.txt",
        fileContent=b"written through the API\n", commitMessage="seed",
    )["commitId"]

    user = ctx.unique_name("sim2real-ccpullonly-u-")
    user_arn = iam.create_user(
        UserName=user, Tags=[{"Key": "sim2real", "Value": "ccpullonly"}])["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    _grant(iam, user, repo_arn, ["codecommit:GitPull"])
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=user, PolicyName=_POLICY), "NoSuchEntity"))
    cred = iam.create_service_specific_credential(
        UserName=user, ServiceName="codecommit.amazonaws.com")["ServiceSpecificCredential"]
    cred_id = cred["ServiceSpecificCredentialId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_service_specific_credential(
            UserName=user, ServiceSpecificCredentialId=cred_id),
        "NoSuchEntity"))
    login = (cred["ServiceUserName"], cred["ServicePassword"])

    # Positive control: the pull half of the same credential works once it has propagated.
    pull = _until_status(ctx, base, "git-upload-pack", login, 200)
    assert pull.status_code == 200, (
        f"upload-pack ref discovery with the pull-only login answered {pull.status_code}: "
        f"{pull.content[:300]!r}"
    )
    assert f"{seed} refs/heads/main" in pull.text, (
        f"upload-pack ref discovery does not advertise main at the seeded commit: "
        f"{pull.text[:400]!r}"
    )

    work = tempfile.mkdtemp(prefix="sim2real-ccpullonly-")
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))
    env = _git_env(ctx)
    scheme, sep, rest = base.partition("://")
    authed = f"{scheme}{sep}{quote(login[0], safe='')}:{quote(login[1], safe='')}@{rest}"
    clone_dir = os.path.join(work, "clone")
    clone = subprocess.run(["git", "clone", "--quiet", authed, clone_dir],
                           capture_output=True, text=True, env=env, timeout=120)
    assert clone.returncode == 0, (
        f"git clone with the pull-only credential exited {clone.returncode}: "
        f"{clone.stderr[-400:]!r}"
    )
    cloned_head = _git(clone_dir, "rev-parse", "HEAD")
    assert cloned_head == seed, f"the clone checked out {cloned_head!r}, not the seed {seed!r}"
    with open(os.path.join(clone_dir, "pushed.txt"), "wb") as fh:
        fh.write(b"sent by the git client\n")
    _git(clone_dir, "add", "-A")
    _git(clone_dir, "-c", "user.name=sim2real", "-c", "user.email=sim2real@example.com",
         "commit", "-q", "-m", "push attempt")
    local_head = _git(clone_dir, "rev-parse", "HEAD")

    # The refusal: push ref discovery is the GitPush authorization point.
    refused = requests.get(f"{base}/info/refs?service=git-receive-pack", auth=login,
                           verify=ctx.http_verify, timeout=60)
    assert refused.status_code == 403, (
        f"receive-pack ref discovery with a GitPull-only login answered {refused.status_code}; "
        f"body {refused.content[:300]!r}"
    )
    assert refused.headers.get("Content-Type") == "text/xml", (
        f"the refusal's Content-Type is {refused.headers.get('Content-Type')!r}"
    )
    want = ("AccessDeniedException",
            f"User: {user_arn} is not authorized to perform: codecommit:GitPush on resource: "
            f"{repo_arn} because no identity-based policy allows the codecommit:GitPush action")
    got = _xml_error(refused.content)
    assert got == want, f"the refusal body is {got!r}, expected {want!r}"

    push = subprocess.run(["git", "-C", clone_dir, "push", "--quiet", "origin", "main"],
                          capture_output=True, text=True, env=env, timeout=120)
    assert push.returncode != 0, (
        f"git push with a GitPull-only credential was accepted: {push.stderr[-300:]!r}"
    )
    assert "The requested URL returned error: 403" in push.stderr, (
        f"the refused git push did not report HTTP 403: {push.stderr[-300:]!r}"
    )
    tip = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert tip == seed, (
        f"main moved to {tip!r} after the refused push; it must stay at the seed {seed!r}"
    )

    # Restore: grant GitPush and the identical push lands.
    _grant(iam, user, repo_arn, ["codecommit:GitPull", "codecommit:GitPush"])
    advert = _until_status(ctx, base, "git-receive-pack", login, 200)
    assert advert.status_code == 200, (
        f"receive-pack ref discovery after GitPush was granted answered {advert.status_code}: "
        f"{advert.content[:300]!r}"
    )
    assert advert.headers.get("Content-Type") == _RECEIVE_ADVERT, (
        f"receive-pack advertisement Content-Type {advert.headers.get('Content-Type')!r}"
    )
    again = subprocess.run(["git", "-C", clone_dir, "push", "--quiet", "origin", "main"],
                           capture_output=True, text=True, env=env, timeout=120)
    assert again.returncode == 0, (
        f"the identical push after GitPush was granted exited {again.returncode}: "
        f"{again.stderr[-400:]!r}"
    )
    tip = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert tip == local_head, f"after the granted push main is {tip!r}, git pushed {local_head!r}"
    landed = cc.get_file(repositoryName=repo, commitSpecifier="main", filePath="pushed.txt")
    assert landed["fileContent"] == b"sent by the git client\n", (
        f"pushed.txt on main reads {landed['fileContent']!r}"
    )


def _grant(iam, user: str, repo_arn: str, actions: list[str]) -> None:
    """Set the user's one inline policy to allow ``actions`` on the one repository."""
    iam.put_user_policy(UserName=user, PolicyName=_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": repo_arn}],
    }))


def _until_status(ctx, base: str, service: str, login, want: int) -> requests.Response:
    """Ref discovery for ``service``, retried while an IAM change has not propagated."""
    resp = None
    for attempt in range(10):
        resp = requests.get(f"{base}/info/refs?service={service}", auth=login,
                            verify=ctx.http_verify, timeout=60)
        if resp.status_code == want or resp.status_code >= 500:
            return resp
        time.sleep(min(2 ** attempt, 20))
    return resp


def _xml_error(body: bytes) -> tuple[str, str]:
    """The root element and Message text of the transport's XML error body."""
    root = ET.fromstring(body.decode("utf-8").strip())
    return root.tag, (root.findtext("Message") or "")


def _git_env(ctx) -> dict:
    """A git environment with no user or system config and no prompting."""
    env = dict(ctx.subprocess_env())
    env.update(GIT_TERMINAL_PROMPT="0", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    return env


def _git(cwd: str, *args: str) -> str:
    r = subprocess.run(["git", "-C", cwd, *args], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, f"git {args[0]} exited {r.returncode}: {r.stderr[-300:]!r}"
    return r.stdout.strip()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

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
