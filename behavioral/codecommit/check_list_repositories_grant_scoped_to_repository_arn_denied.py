"""list-repositories-grant-scoped-to-repository-arn-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-repositories-grant-scoped-to-repository-arn-denied"
GROUP = "authorization"
SERVICES = ["codecommit"]

_POLICY = "sim2real-list-scope"
# IAM reports no moment at which a new role or policy takes effect; retry its first use.
_PROPAGATION_CODES = {"AccessDenied", "AccessDeniedException", "InvalidClientTokenId",
                      "UnrecognizedClientException"}


def _refusal(fn):
    """(code, message) of the ClientError fn raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {answer!r}")


def _until_allowed(fn, what: str, attempts: int = 10):
    """fn() once the grant it needs has propagated; bounded, backing off from 1 s."""
    delay = 1.0
    last = None
    for _ in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PROPAGATION_CODES:
                raise
            last = exc.response["Error"]
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"{what} still refused after {attempts} attempts: {last!r}")


def _grant(resource: str, repo_arn: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "codecommit:ListRepositories", "Resource": resource},
            {"Effect": "Allow", "Action": "codecommit:GetRepository", "Resource": repo_arn},
        ],
    })


def _drop_role(iam, role: str) -> None:
    try:
        for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=name)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListRepositories takes no resource: an identity grant naming a repository ARN does not
    authorize it, while the same principal reads that repository, and Resource "*" does.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/auth-and-access-control.html
    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/auth-and-access-control-permissions-reference.html
    """
    cc = ctx.client("codecommit")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    repo = ctx.unique_name("sim2real-cclist-")
    made = cc.create_repository(
        repositoryName=repo,
        repositoryDescription="sim2real list scope",
        tags={"sim2real": CHECK},
    )["repositoryMetadata"]
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))
    repo_arn = made["Arn"]
    assert re.fullmatch(
        rf"arn:[^:]+:codecommit:{re.escape(ctx.region)}:{ctx.account}:{re.escape(repo)}", repo_arn
    ), (
        f"repository ARN has an unexpected form: {repo_arn!r}"
    )

    role = ctx.unique_name("sim2real-cclist-")
    partition = repo_arn.split(":")[1]
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    })
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"role ARN has an unexpected form: {role_arn!r}"
    )
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=_grant(repo_arn, repo_arn))

    creds = _until_allowed(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="list-scope")["Credentials"],
        "AssumeRole",
    )
    for field in ("AccessKeyId", "SecretAccessKey", "SessionToken"):
        assert isinstance(creds.get(field), str) and creds[field], f"AssumeRole returned no {field}"
    scoped = ctx.client("codecommit", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    caller = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }).get_caller_identity()["Arn"]

    # Control: the repository-scoped statement is in force for this principal.
    seen = _until_allowed(lambda: scoped.get_repository(repositoryName=repo), "GetRepository")
    assert seen["repositoryMetadata"]["repositoryName"] == repo, (
        f"GetRepository through the role answered {seen['repositoryMetadata']!r}"
    )

    denied = _refusal(lambda: scoped.list_repositories())
    assert denied == (
        "AccessDeniedException",
        f"User: {caller} is not authorized to perform: codecommit:ListRepositories "
        "because no identity-based policy allows the codecommit:ListRepositories action",
    ), f"ListRepositories under a repository-ARN grant gave {denied!r}"

    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=_grant("*", repo_arn))

    def _names() -> list:
        return [r["repositoryName"]
                for page in scoped.get_paginator("list_repositories").paginate()
                for r in page["repositories"]]

    names = _until_allowed(_names, "ListRepositories under Resource *")
    assert repo in names, f"ListRepositories under Resource * omits the check's repository {repo!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
