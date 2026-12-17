"""list-branches-followed-to-the-end-lists-every-pushed-branch-once-at-its-commit."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from urllib.parse import quote

from botocore.exceptions import ClientError
from fidelity_tests_runner import require_tools

from behavioral_harness import tags

CHECK = "list-branches-followed-to-the-end-lists-every-pushed-branch-once-at-its-commit"
GROUP = "pagination"
SERVICES = ["codecommit"]

# A large set of branches, pushed as one git push (under its 4,000-reference cap).
_EXTRA_BRANCHES = 1200
# An odd stride, so the GetBranch sample spans the whole set and lands on both commits.
_SAMPLE_STRIDE = 47


def _gone_ok(undo, *not_found):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _git(cwd, env, *args, timeout=120):
    done = subprocess.run(
        ["git", "-C", cwd, *args], capture_output=True, text=True, env=env, timeout=timeout,
    )
    assert done.returncode == 0, f"git {args[0]} exited {done.returncode}: {done.stderr[-400:]!r}"
    return done.stdout.strip()


def _commit(work, env, name, text, message):
    with open(os.path.join(work, name), "w") as fh:
        fh.write(text)
    _git(work, env, "add", name)
    _git(work, env, "commit", "-q", "-m", message)
    return _git(work, env, "rev-parse", "HEAD")


def _push_user(ctx, iam, repo_arn):
    """An IAM user allowed only to push to and pull from this repository, with a git credential."""
    user = ctx.unique_name("sim2real-cc-lbpush-")
    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": "list-branches-listing"}])
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["codecommit:GitPush", "codecommit:GitPull"],
            "Resource": repo_arn,
        }],
    })
    iam.put_user_policy(UserName=user, PolicyName="push-own-repository", PolicyDocument=policy)
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_user_policy(UserName=user, PolicyName="push-own-repository"),
        "NoSuchEntity",
    ))
    cred = iam.create_service_specific_credential(
        UserName=user, ServiceName="codecommit.amazonaws.com",
    )["ServiceSpecificCredential"]
    cred_id = cred["ServiceSpecificCredentialId"]
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_service_specific_credential(
            UserName=user, ServiceSpecificCredentialId=cred_id,
        ),
        "NoSuchEntity",
    ))
    return cred["ServiceUserName"], cred["ServicePassword"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:native", "plane:data")
def run(ctx) -> None:
    """ListBranches, followed to the end, lists exactly the branches one git push made, each once;
    branches sampled across the set read back at their own commit, and an unissued token is refused.
    """
    require_tools("git")
    cc = ctx.client("codecommit")
    iam = ctx.client("iam")

    repo = ctx.unique_name("sim2real-cc-lbpage-")
    meta = cc.create_repository(
        repositoryName=repo, tags={"sim2real": "list-branches-listing"},
    )["repositoryMetadata"]
    ctx.on_cleanup(_gone_ok(
        lambda: cc.delete_repository(repositoryName=repo), "RepositoryDoesNotExistException",
    ))
    login, secret = _push_user(ctx, iam, meta["Arn"])

    work = tempfile.mkdtemp(prefix="sim2real-cc-lbpage-")
    ctx.on_cleanup(lambda: shutil.rmtree(work))
    env = dict(ctx.subprocess_env())
    # No user or system git config, so only the credential in the URL authenticates.
    env.update(GIT_TERMINAL_PROMPT="0", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    url, headers = ctx.endpoint_route(meta["cloneUrlHttp"])
    if headers:
        env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.extraHeader",
                   GIT_CONFIG_VALUE_0=f"Host: {headers['Host']}")
    scheme, _, rest = url.partition("://")
    remote = f"{scheme}://{quote(login, safe='')}:{quote(secret, safe='')}@{rest}"

    _git(work, env, "init", "-q", "-b", "main")
    _git(work, env, "config", "user.name", "lister")
    _git(work, env, "config", "user.email", "lister@example.com")
    first = _commit(work, env, "README.txt", "branch listing\n", "first")
    second = _commit(work, env, "NOTES.txt", "second commit\n", "second")

    # Even-numbered branches stay at the first commit, odd-numbered ones move to the second.
    extra = [f"topic/{i:04d}" for i in range(_EXTRA_BRANCHES)]
    expected = {"main": second}
    expected.update({b: (first if i % 2 == 0 else second) for i, b in enumerate(extra)})
    lines = "".join(f"create refs/heads/{b} {expected[b]}\n" for b in extra)
    made = subprocess.run(["git", "-C", work, "update-ref", "--stdin"], input=lines,
                          capture_output=True, text=True, env=env, timeout=120)
    assert made.returncode == 0, f"git update-ref exited {made.returncode}: {made.stderr[-400:]!r}"

    # The new credential takes a short while to be accepted; retry the push a bounded number of times.
    push = None
    for attempt in range(8):
        push = subprocess.run(
            ["git", "-C", work, "push", "--quiet", remote, "refs/heads/*:refs/heads/*"],
            capture_output=True, text=True, env=env, timeout=300,
        )
        if push.returncode == 0:
            break
        time.sleep(min(2 * 2 ** attempt, 20))
    assert push.returncode == 0, (
        f"git push of {len(expected)} branches exited {push.returncode}: {push.stderr[-400:]!r}"
    )

    listed = []
    token = None
    calls = 0
    while True:
        answer = cc.list_branches(repositoryName=repo, **({"nextToken": token} if token else {}))
        calls += 1
        listed.extend(answer["branches"])
        token = answer.get("nextToken")
        if not token:
            break
        assert calls <= 50, f"ListBranches kept issuing tokens after {calls} calls"

    repeated = sorted({b for b in listed if listed.count(b) > 1})
    assert not repeated, f"branches listed more than once in {calls} call(s): {repeated[:10]!r}"
    assert set(listed) == set(expected), (
        f"the listing of {len(listed)} branches misses {sorted(set(expected) - set(listed))[:10]!r} "
        f"and adds {sorted(set(listed) - set(expected))[:10]!r}"
    )

    bogus = "c2ltMnJlYWwtYnJhbmNoLXRva2Vu"
    try:
        answer = cc.list_branches(repositoryName=repo, nextToken=bogus)
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"ListBranches accepted a token it never issued: {answer!r}")
    # ListBranches answers this refusal with an empty message.
    assert refused == ("InvalidContinuationTokenException", ""), (
        f"an unissued ListBranches token gave {refused!r}"
    )

    sample = ["main", *extra[::_SAMPLE_STRIDE], extra[-1]]
    wrong = {}
    for name in sample:
        at = cc.get_branch(repositoryName=repo, branchName=name)["branch"]["commitId"]
        if at != expected[name]:
            wrong[name] = (at, expected[name])
    assert not wrong, (
        f"{len(wrong)} of {len(sample)} sampled branches read back at the wrong commit: {wrong!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
