"""get-file-without-identity-grant-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-file-without-identity-grant-denied"
GROUP = "authorization"
SERVICES = ["codecommit", "iam"]

# Codes a fresh access key or grant answers with until it propagates; a just-issued key can
# also read as the repository key being unavailable.
_KEY_CODES = {
    "UnrecognizedClientException",
    "InvalidSignatureException",
    "AccessDeniedException",
    "EncryptionKeyUnavailableException",
}
_FILE_BODY = b"content readable only through an identity grant\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of the refused call; an accepted call fails the check."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call was accepted where AWS refuses it")


def _until_admitted(call, what: str, attempts: int = 10):
    """Retry ``call`` while new keys or a new grant are still propagating; bounded, backs off."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _KEY_CODES or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 40.0)
    raise AssertionError(f"{what} never admitted")


def _user_with_key(ctx, iam, prefix: str):
    """A user of the check's own with an access key; both deleted in cleanup."""
    name = ctx.unique_name(prefix)
    iam.create_user(UserName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=name), "NoSuchEntity"))
    key = iam.create_access_key(UserName=name)["AccessKey"]
    ctx.on_cleanup(
        _teardown(
            lambda kid=key["AccessKeyId"]: iam.delete_access_key(UserName=name, AccessKeyId=kid),
            "NoSuchEntity",
        )
    )
    creds = {
        "aws_access_key_id": key["AccessKeyId"],
        "aws_secret_access_key": key["SecretAccessKey"],
    }
    return name, creds


def _put_policy(ctx, iam, user: str, policy_name: str, statements: list) -> None:
    iam.put_user_policy(
        UserName=user,
        PolicyName=policy_name,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_user_policy(UserName=user, PolicyName=policy_name),
            "NoSuchEntity",
        )
    )


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A repository carries no policy of its own: a user whose identity policy grants no read is
    refused GetFile while it can list the repository, and an identity grant alone admits the read.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/auth-and-access-control.html
    """
    iam = ctx.client("iam")
    cc = ctx.client("codecommit")

    repo = ctx.unique_name("sim2real-xsvc-ccnogrant-")
    meta = cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})["repositoryMetadata"]
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo)))
    repo_arn = meta["Arn"]
    commit = cc.put_file(
        repositoryName=repo,
        branchName="main",
        filePath="doc.txt",
        fileContent=_FILE_BODY,
        commitMessage="seed",
    )["commitId"]

    user, creds = _user_with_key(ctx, iam, "sim2real-xsvc-ccnogrant-u-")
    _put_policy(
        ctx,
        iam,
        user,
        "list-only",
        [{"Effect": "Allow", "Action": "codecommit:ListRepositories", "Resource": "*"}],
    )
    as_user = ctx.client("codecommit", creds=creds)

    def _listed() -> set:
        names, token = set(), None
        while True:
            page = as_user.list_repositories(**({"nextToken": token} if token else {}))
            names |= {r["repositoryName"] for r in page.get("repositories", [])}
            token = page.get("nextToken")
            if not token:
                return names

    listed = _until_admitted(_listed, "ListRepositories for the user")
    assert repo in listed, f"the user's listing lacks the repository; {len(listed)} names listed"

    code, message = _refusal(lambda: as_user.get_file(repositoryName=repo, filePath="doc.txt"))
    assert code == "AccessDeniedException", (
        f"GetFile without a grant answered {code!r}, expected 'AccessDeniedException'"
    )
    assert message.startswith("User: arn:") and message.endswith(
        " because no identity-based policy allows the codecommit:GetFile action"
    ), "the GetFile refusal's message is not the no-identity-policy denial"
    for label, part in (
        ("the denied action", "is not authorized to perform: codecommit:GetFile on resource: "),
        ("the calling user", f":user/{user} "),
        ("the repository", f"on resource: {repo_arn} "),
    ):
        assert part in message, f"the GetFile refusal's message does not name {label}"

    _put_policy(
        ctx,
        iam,
        user,
        "read-file",
        [{"Effect": "Allow", "Action": "codecommit:GetFile", "Resource": repo_arn}],
    )
    read = _until_admitted(
        lambda: as_user.get_file(repositoryName=repo, filePath="doc.txt"),
        "GetFile after the identity grant",
    )
    assert read["fileContent"] == _FILE_BODY, (
        f"GetFile returned {read['fileContent']!r}, expected {_FILE_BODY!r}"
    )
    assert read["commitId"] == commit, (
        f"GetFile resolved commit {read['commitId']!r}, expected the seeded {commit!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
