"""git-clone-of-a-repository-outside-the-credential-policy-rejected."""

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

CHECK = "git-clone-of-a-repository-outside-the-credential-policy-rejected"
GROUP = "auth"
SERVICES = ["codecommit"]

_POLICY = "scoped-git-access"


@tags("axis:rejection", "concern:negative-classes", "concern:data-plane", "dp:native",
      "plane:data", "cap:c7")
def run(ctx) -> None:
    """A git credential whose policy names one repository is refused ref discovery and a clone of a
    second repository in the same account; adding that repository to the policy's Resource lets the
    same clone and a push to it succeed.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/customer-managed-policies.html
    """
    require_tools("git")
    cc = ctx.client("codecommit")
    iam = ctx.client("iam")

    allowed = _repository(ctx, cc, "sim2real-ccscope-in-")
    outside = _repository(ctx, cc, "sim2real-ccscope-out-")

    user = ctx.unique_name("sim2real-ccscope-u-")
    user_arn = iam.create_user(
        UserName=user, Tags=[{"Key": "sim2real", "Value": "ccscope"}])["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    _scope(iam, user, [allowed["arn"]])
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

    # Positive control: the repository the policy names is served to this login.
    ok = _discover(ctx, allowed["url"], login, until=200)
    assert ok.status_code == 200, (
        f"ref discovery on the repository the policy names answered {ok.status_code}: "
        f"{ok.content[:300]!r}"
    )
    assert f"{allowed['seed']} refs/heads/main" in ok.text, (
        f"ref discovery on the allowed repository does not advertise its seed: {ok.text[:300]!r}"
    )

    # The refusal: the same login on a repository outside the policy's Resource.
    denied = _discover(ctx, outside["url"], login, until=None)
    assert denied.status_code == 403, (
        f"ref discovery on a repository outside the policy answered {denied.status_code}; "
        f"body {denied.content[:300]!r}"
    )
    assert denied.headers.get("Content-Type") == "text/xml", (
        f"the refusal's Content-Type is {denied.headers.get('Content-Type')!r}"
    )
    want = ("AccessDeniedException",
            f"User: {user_arn} is not authorized to perform: codecommit:GitPull on resource: "
            f"{outside['arn']} because no identity-based policy allows the codecommit:GitPull "
            "action")
    got = _xml_error(denied.content)
    assert got == want, f"the refusal body is {got!r}, expected {want!r}"

    work = tempfile.mkdtemp(prefix="sim2real-ccscope-")
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))
    env = _git_env(ctx)
    target = os.path.join(work, "outside")
    clone = subprocess.run(["git", "clone", "--quiet", _authed(outside["url"], login), target],
                           capture_output=True, text=True, env=env, timeout=120)
    assert clone.returncode != 0, "git clone of a repository outside the policy succeeded"
    assert "The requested URL returned error: 403" in clone.stderr, (
        f"the refused clone did not report HTTP 403: {clone.stderr[-300:]!r}"
    )
    assert not os.path.exists(target), "the refused clone left a working tree behind"
    tip = cc.get_branch(repositoryName=outside["name"], branchName="main")["branch"]["commitId"]
    assert tip == outside["seed"], (
        f"the outside repository's main is {tip!r}; it must stay at {outside['seed']!r}"
    )

    # Restore: the policy names both repositories, and the identical clone and a push succeed.
    _scope(iam, user, [allowed["arn"], outside["arn"]])
    now = _discover(ctx, outside["url"], login, until=200)
    assert now.status_code == 200, (
        f"ref discovery after the policy named the repository answered {now.status_code}: "
        f"{now.content[:300]!r}"
    )
    again = subprocess.run(["git", "clone", "--quiet", _authed(outside["url"], login), target],
                           capture_output=True, text=True, env=env, timeout=120)
    assert again.returncode == 0, (
        f"the identical clone after the grant exited {again.returncode}: {again.stderr[-300:]!r}"
    )
    head = _git(target, "rev-parse", "HEAD")
    assert head == outside["seed"], f"the clone checked out {head!r}, not {outside['seed']!r}"
    with open(os.path.join(target, "granted.txt"), "wb") as fh:
        fh.write(b"pushed once the policy named this repository\n")
    _git(target, "add", "-A")
    _git(target, "-c", "user.name=sim2real", "-c", "user.email=sim2real@example.com",
         "commit", "-q", "-m", "granted push")
    pushed = _git(target, "rev-parse", "HEAD")
    push = subprocess.run(["git", "-C", target, "push", "--quiet", "origin", "main"],
                          capture_output=True, text=True, env=env, timeout=120)
    assert push.returncode == 0, (
        f"the push after the grant exited {push.returncode}: {push.stderr[-300:]!r}"
    )
    tip = cc.get_branch(repositoryName=outside["name"], branchName="main")["branch"]["commitId"]
    assert tip == pushed, f"after the push main is {tip!r}; git pushed {pushed!r}"


def _repository(ctx, cc, prefix: str) -> dict:
    """A seeded repository of the check's own, deleted at the end."""
    name = ctx.unique_name(prefix)
    meta = cc.create_repository(
        repositoryName=name, repositoryDescription="sim2real git policy scope",
        tags={"sim2real": "ccscope"},
    )["repositoryMetadata"]
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=name),
                             "RepositoryDoesNotExistException"))
    seed = cc.put_file(
        repositoryName=name, branchName="main", filePath="seed.txt",
        fileContent=f"seed of {name}\n".encode(), commitMessage="seed",
    )["commitId"]
    return {"name": name, "arn": meta["Arn"], "url": ctx.endpoint_url(meta["cloneUrlHttp"]),
            "seed": seed}


def _scope(iam, user: str, resources: list[str]) -> None:
    """Allow GitPull and GitPush on exactly ``resources``."""
    iam.put_user_policy(UserName=user, PolicyName=_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["codecommit:GitPull", "codecommit:GitPush"],
                       "Resource": resources}],
    }))


def _discover(ctx, url: str, login, *, until: int | None) -> requests.Response:
    """upload-pack ref discovery; with ``until``, retried while an IAM change propagates."""
    resp = None
    for attempt in range(10):
        resp = requests.get(f"{url}/info/refs?service=git-upload-pack", auth=login,
                            verify=ctx.http_verify, timeout=60)
        if until is None or resp.status_code not in (401, 403):
            return resp
        time.sleep(min(2 ** attempt, 20))
    return resp


def _authed(url: str, login) -> str:
    scheme, sep, rest = url.partition("://")
    return f"{scheme}{sep}{quote(login[0], safe='')}:{quote(login[1], safe='')}@{rest}"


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
