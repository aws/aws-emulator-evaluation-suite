"""batch-get-repositories-grant-naming-one-repository-denies-a-request-for-two."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-repositories-grant-naming-one-repository-denies-a-request-for-two"
GROUP = "authorization"
SERVICES = ["codecommit"]

_POLICY = "batch-get-named-repositories"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(
        f"expected a refusal, but the call returned {len(got.get('repositories', []))} repositories"
    )


def _grant(iam, role: str, repo_arns: list[str]) -> None:
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "codecommit:BatchGetRepositories", "Resource": repo_arns}]}
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps(doc))


def _until_allowed(fn) -> dict:
    """``fn()``, retried only while a just-written identity policy has not yet taken effect."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            retry = code in ("AccessDeniedException", "UnrecognizedClientException")
            if not retry or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _assume(sts, role_arn: str) -> dict:
    """AssumeRole, retried while the new role's trust policy propagates."""
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-reader")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BatchGetRepositories is authorized against every repository it names: a grant on one
    repository serves that one alone and refuses a request adding a second, until both are granted.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/auth-and-access-control-permissions-reference.html
    """
    cc = ctx.client("codecommit")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    granted = ctx.unique_name("sim2real-behav-ccgrant-")
    other = ctx.unique_name("sim2real-behav-ccother-")
    arns = {}
    for repo in (granted, other):
        meta = cc.create_repository(repositoryName=repo, tags={"sim2real": "batch-get-scope"})
        ctx.on_cleanup(_teardown(lambda r=repo: cc.delete_repository(repositoryName=r),
                                 "RepositoryDoesNotExistException"))
        arns[repo] = meta["repositoryMetadata"]["Arn"]
        assert arns[repo] == f"arn:aws:codecommit:{ctx.region}:{ctx.account}:{repo}", (
            f"CreateRepository returned an ARN of {len(arns[repo])} chars, not this repository's"
        )

    role = ctx.unique_name("sim2real-behav-ccread-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    created = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                              Tags=[{"Key": "sim2real", "Value": "batch-get-scope"}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    _grant(iam, role, [arns[granted]])
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY), "NoSuchEntity"))

    assumed = _assume(sts, created["Role"]["Arn"])
    creds = assumed["Credentials"]
    session_arn = assumed["AssumedRoleUser"]["Arn"]
    session_form = (
        rf"arn:aws:sts::{re.escape(ctx.account)}:assumed-role/{re.escape(role)}/sim2real-reader"
    )
    assert re.fullmatch(session_form, session_arn), (
        f"the assumed session ARN ({len(session_arn)} chars) is not the role's reader session"
    )
    reader = ctx.client("codecommit", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    # Positive control: the granted repository alone is served.
    alone = _until_allowed(lambda: reader.batch_get_repositories(repositoryNames=[granted]))
    assert [r["repositoryName"] for r in alone["repositories"]] == [granted], (
        f"the granted repository alone returned {len(alone['repositories'])} repositories"
    )

    code, message = _refusal(
        lambda: reader.batch_get_repositories(repositoryNames=[granted, other]))
    assert code == "AccessDeniedException", f"naming an ungranted repository gave {code!r}"
    expected = (
        f"User: {session_arn} is not authorized to perform: codecommit:BatchGetRepositories on "
        f"resource: {arns[other]} because no identity-based policy allows the "
        "codecommit:BatchGetRepositories action"
    )
    assert message == expected, (
        f"refusal message differs from the expected form ({len(message)} vs {len(expected)} chars)"
        f": {message.replace(session_arn, '<session>').replace(ctx.account, '<account>')!r}"
    )

    # Restore: granting the second repository serves the identical request.
    _grant(iam, role, [arns[granted], arns[other]])
    both = _until_allowed(
        lambda: reader.batch_get_repositories(repositoryNames=[granted, other]))
    names = sorted(r["repositoryName"] for r in both["repositories"])
    assert names == sorted([granted, other]), f"the widened grant served {len(names)} repositories"
    assert both["repositoriesNotFound"] == [], "a granted repository was reported not found"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
