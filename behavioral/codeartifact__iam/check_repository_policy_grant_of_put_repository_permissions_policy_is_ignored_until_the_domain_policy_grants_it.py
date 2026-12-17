"""repository-policy-grant-of-put-repository-permissions-policy-is-ignored-until-the-domain-policy-grants-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repository-policy-grant-of-put-repository-permissions-policy-is-ignored-until-the-domain-policy-grants-it"
GROUP = "resource-policies"
SERVICES = ["codeartifact", "iam"]

_SESSION = "repo-writer"
_WAIT_S = 180.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _outcome(call):
    """The call's response, or the ``(code, message)`` pair it was refused with."""
    try:
        return call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


def _until(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)`` holds; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up after {budget_s:.0f}s waiting for {what}; last saw {value!r}")
        time.sleep(2.0)


def _remove_repository(ca, domain: str, repository: str) -> None:
    _teardown(lambda: ca.delete_repository(domain=domain, repository=repository),
              "ResourceNotFoundException")()


def _remove_domain(ca, domain: str) -> None:
    _teardown(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException")()


def _session_for(ctx, role_arn: str) -> dict:
    """Credentials of ``role_arn``, retrying a bounded number of times while the new role propagates."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            return {"aws_access_key_id": got["AccessKeyId"],
                    "aws_secret_access_key": got["SecretAccessKey"],
                    "aws_session_token": got["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError("unreachable")


def _while_principal_propagates(write):
    """Run ``write``; a new role is refused as a policy principal until IAM propagates it."""
    for attempt in range(10):
        try:
            return write()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError("unreachable")


def _document(principal: str, actions: list[str]) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": principal},
                       "Action": actions, "Resource": "*"}],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A repository policy granting a role PutRepositoryPermissionsPolicy is ignored for that call
    (AccessDeniedException, policy unchanged) while its DescribeRepository grant works; once the
    domain policy grants the action, the identical call replaces the repository policy.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/repo-policies.html
    """
    ca = ctx.client("codeartifact")
    iam = ctx.client("iam")
    domain = ctx.unique_name("ca-rp-").lower()
    repository = ctx.unique_name("ca-rp-repo-")
    tag = [{"key": "purpose", "value": "repository-policy-put"}]

    domain_arn = ca.create_domain(domain=domain, tags=tag)["domain"]["arn"]
    ctx.on_cleanup(lambda: _remove_domain(ca, domain))
    match = re.fullmatch(
        rf"arn:(aws[a-z-]*):codeartifact:{re.escape(ctx.region)}:{ctx.account}:domain/{domain}",
        domain_arn)
    assert match, f"CreateDomain returned an ARN of unexpected form: {domain_arn!r}"
    partition = match.group(1)
    repo_arn = ca.create_repository(domain=domain, repository=repository, tags=tag)["repository"]["arn"]
    ctx.on_cleanup(lambda: _remove_repository(ca, domain, repository))
    expected_repo_arn = (
        f"arn:{partition}:codeartifact:{ctx.region}:{ctx.account}:repository/{domain}/{repository}")
    assert repo_arn == expected_repo_arn, f"CreateRepository returned ARN {repo_arn!r}"

    # The role's identity policy grants nothing in CodeArtifact: every grant it uses is a resource policy.
    role = ctx.unique_name("ca-rp-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "purpose", "Value": "repository-policy-put"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert role_arn == f"arn:{partition}:iam::{ctx.account}:role/{role}", f"CreateRole gave {role_arn!r}"
    iam.put_role_policy(RoleName=role, PolicyName="identity-only-sts", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="identity-only-sts"), "NoSuchEntity"))

    owner_doc = _document(role_arn, ["codeartifact:DescribeRepository",
                                     "codeartifact:PutRepositoryPermissionsPolicy"])
    owner_rev = _while_principal_propagates(lambda: ca.put_repository_permissions_policy(
        domain=domain, repository=repository, policyDocument=owner_doc))["policy"]["revision"]
    assert isinstance(owner_rev, str) and owner_rev, f"the owner's put returned revision {owner_rev!r}"

    writer = ctx.client("codeartifact", creds=_session_for(ctx, role_arn))
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"

    # Twin control: the same repository policy's DescribeRepository grant is live for the role.
    described = _until(lambda: _outcome(lambda: writer.describe_repository(
        domain=domain, repository=repository)), lambda r: isinstance(r, dict), budget_s=_WAIT_S,
        what="the repository policy's DescribeRepository grant to reach the role")
    assert described["repository"]["arn"] == repo_arn, (
        f"the role read repository {described['repository'].get('arn')!r}, expected {repo_arn!r}")

    writer_doc = _document(role_arn, ["codeartifact:DescribeRepository", "codeartifact:ListPackages"])
    put = lambda: _outcome(lambda: writer.put_repository_permissions_policy(  # noqa: E731
        domain=domain, repository=repository, policyDocument=writer_doc))
    denial = (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: "
        f"codeartifact:PutRepositoryPermissionsPolicy on resource: {repo_arn} because no "
        f"identity-based policy allows the codeartifact:PutRepositoryPermissionsPolicy action",
    )
    for _ in range(3):
        refused = put()
        assert refused == denial, (
            f"with the grant only in the repository policy, the role's put answered {refused!r}; "
            f"expected {denial!r}")
        time.sleep(2.0)

    held = ca.get_repository_permissions_policy(domain=domain, repository=repository)["policy"]
    assert (json.loads(held["document"]), held["revision"]) == (json.loads(owner_doc), owner_rev), (
        f"after the refused put the repository policy reads {held!r}; expected the owner's document "
        f"at its revision")

    _while_principal_propagates(lambda: ca.put_domain_permissions_policy(
        domain=domain, policyDocument=_document(role_arn, ["codeartifact:PutRepositoryPermissionsPolicy"])))
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain_permissions_policy(domain=domain),
                             "ResourceNotFoundException"))

    accepted = _until(put, lambda r: isinstance(r, dict), budget_s=_WAIT_S,
                      what="the domain policy's PutRepositoryPermissionsPolicy grant to reach the role")
    new_rev = accepted["policy"]["revision"]
    assert accepted["policy"]["resourceArn"] == repo_arn and new_rev != owner_rev, (
        f"the granted put returned resource {accepted['policy'].get('resourceArn')!r} at revision "
        f"{new_rev!r}; expected {repo_arn!r} at a revision other than the owner's")

    now = ca.get_repository_permissions_policy(domain=domain, repository=repository)["policy"]
    assert (json.loads(now["document"]), now["revision"]) == (json.loads(writer_doc), new_rev), (
        f"the owner now reads the repository policy as {now!r}; expected the role's document at "
        f"revision {new_rev!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
