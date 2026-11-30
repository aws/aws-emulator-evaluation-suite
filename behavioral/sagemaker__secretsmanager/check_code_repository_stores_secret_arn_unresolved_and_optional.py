"""code-repository-stores-secret-arn-unresolved-and-optional."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-repository-stores-secret-arn-unresolved-and-optional"
GROUP = "cross-service"
SERVICES = ["sagemaker", "secretsmanager"]

_REPO_URL = "https://example.com/sim2real/analysis-notebooks.git"
_PURGE_BUDGET_S = 60.0


def _gone_secret(fn):
    """Runs a secret delete, treating an already-deleted secret as done."""
    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _gone_repo(fn):
    """Runs a repository delete; SageMaker answers ValidationException for a missing one."""
    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
    return undo


def _lookup(fn):
    """(code, message) ``fn`` raises, or ("answered", None) while it still succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    return "answered", None


def _secret_arn_head(ctx, arn):
    """Asserts ``arn`` names a Secrets Manager secret in this account and Region."""
    assert arn.split(":", 6)[:6] == ["arn", "aws", "secretsmanager", ctx.region, ctx.account, "secret"], (
        "CreateSecret returned an ARN that is not a secret in this account and Region"
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Git repository records its Secrets Manager ARN verbatim, including one naming a deleted secret,
    only the URL is required, and the live secret it names keeps its one version and value.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/nbi-git-resource.html
    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_GitConfig.html
    """
    sm = ctx.client("secretsmanager")
    sg = ctx.client("sagemaker")
    marker = [{"Key": "sim2real", "Value": CHECK}]
    credentials = {"username": "jane-doe", "password": "placeholder-not-a-token"}

    cred = sm.create_secret(
        Name=ctx.unique_name("sim2real-xsvc-gitcred"),
        SecretString=json.dumps(credentials),
        Tags=marker,
    )
    ctx.on_cleanup(_gone_secret(lambda a=cred["ARN"]: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True)))
    _secret_arn_head(ctx, cred["ARN"])

    retired = sm.create_secret(
        Name=ctx.unique_name("sim2real-xsvc-gitold"),
        SecretString=json.dumps(credentials),
        Tags=marker,
    )
    ctx.on_cleanup(_gone_secret(lambda a=retired["ARN"]: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True)))
    _secret_arn_head(ctx, retired["ARN"])

    full = ctx.unique_name("sim2real-xsvc-repofull").replace("_", "-")[:63]
    sg.create_code_repository(
        CodeRepositoryName=full,
        GitConfig={"RepositoryUrl": _REPO_URL, "Branch": "main", "SecretArn": cred["ARN"]},
        Tags=marker,
    )
    ctx.on_cleanup(_gone_repo(lambda: sg.delete_code_repository(CodeRepositoryName=full)))
    shown = sg.describe_code_repository(CodeRepositoryName=full)["GitConfig"]
    assert shown == {"RepositoryUrl": _REPO_URL, "Branch": "main", "SecretArn": cred["ARN"]}, (
        f"GitConfig read back as {sorted(shown)!r} with SecretArn matching {shown.get('SecretArn') == cred['ARN']!r}"
    )

    bare = ctx.unique_name("sim2real-xsvc-repobare").replace("_", "-")[:63]
    sg.create_code_repository(CodeRepositoryName=bare, GitConfig={"RepositoryUrl": _REPO_URL}, Tags=marker)
    ctx.on_cleanup(_gone_repo(lambda: sg.delete_code_repository(CodeRepositoryName=bare)))
    bare_shown = sg.describe_code_repository(CodeRepositoryName=bare)["GitConfig"]
    assert bare_shown == {"RepositoryUrl": _REPO_URL}, (
        f"a URL-only repository read back GitConfig keys {sorted(bare_shown)!r}, expected only RepositoryUrl"
    )

    sm.delete_secret(SecretId=retired["ARN"], ForceDeleteWithoutRecovery=True)
    # A forced delete completes asynchronously; poll until the secret is not found.
    deadline = time.monotonic() + _PURGE_BUDGET_S
    while True:
        gone = _lookup(lambda: sm.describe_secret(SecretId=retired["ARN"]))
        if gone[0] != "answered" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert gone == ("ResourceNotFoundException", "Secrets Manager can't find the specified secret."), (
        f"the force-deleted secret answered DescribeSecret with {gone!r}"
    )

    sg.update_code_repository(CodeRepositoryName=full, GitConfig={"SecretArn": retired["ARN"]})
    moved = sg.describe_code_repository(CodeRepositoryName=full)["GitConfig"]
    assert moved.get("SecretArn") == retired["ARN"], (
        "UpdateCodeRepository did not store the deleted secret's ARN as given"
    )
    assert moved.get("Branch") == "main" and moved.get("RepositoryUrl") == _REPO_URL, (
        f"updating only SecretArn changed the other GitConfig fields: keys {sorted(moved)!r}"
    )

    # Neither repository wrote to or rotated the live secret it named.
    still = sm.describe_secret(SecretId=cred["ARN"])
    assert list(still["VersionIdsToStages"].values()) == [["AWSCURRENT"]], (
        f"the credential secret gained versions or stages: {list(still['VersionIdsToStages'].values())!r}"
    )
    value = sm.get_secret_value(SecretId=cred["ARN"])["SecretString"]
    assert json.loads(value) == credentials, "the credential secret's value changed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
