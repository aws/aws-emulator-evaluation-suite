"""user-policy-naming-a-principal-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-policy-naming-a-principal-rejected"
GROUP = "authorization"
SERVICES = ["codecommit", "iam"]

# Codes a fresh access key or grant answers with until it propagates; a just-issued key can
# also read as the repository key being unavailable.
_RETRYABLE = (
    "UnrecognizedClientException",
    "InvalidSignatureException",
    "AccessDeniedException",
    "EncryptionKeyUnavailableException",
)
_CONTENT = b"read by the user the policy is attached to\n"


def _teardown(undo, *not_found: str):
    """Teardown that tolerates only ``not_found`` and raises any other failure."""

    def inner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return inner


def _code_and_message(call):
    """What AWS refused ``call`` with; raises when the call succeeds."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; AWS refuses it")


def _retry_until_ok(call, label: str):
    """Repeat ``call`` through IAM propagation; 10 attempts, exponential backoff."""
    wait = 1.0
    for attempt in range(1, 11):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _RETRYABLE or attempt == 10:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 40.0)
    raise AssertionError(f"{label} still refused")


def _assert_denied(got, user: str, arn: str, what: str) -> None:
    """``got`` is GetFile's refusal for ``user``, whom no identity policy grants it on ``arn``."""
    code, message = got
    assert code == "AccessDeniedException", f"{what} answered {code!r}, expected 'AccessDeniedException'"
    assert message.startswith("User: arn:") and message.endswith(
        " because no identity-based policy allows the codecommit:GetFile action"
    ), f"{what}: the refusal's message is not the no-identity-policy denial"
    for label, part in (
        ("the denied action", "is not authorized to perform: codecommit:GetFile on resource: "),
        ("the calling user", f":user/{user} "),
        ("the repository", f"on resource: {arn} "),
    ):
        assert part in message, f"{what}: the refusal's message does not name {label}"


def _member(ctx, iam, prefix: str):
    """A user of the check's own, its access key and a client signed with it."""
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
    iam.put_user_policy(
        UserName=name,
        PolicyName="list",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "codecommit:ListRepositories", "Resource": "*"}],
            }
        ),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_user_policy(UserName=name, PolicyName="list"), "NoSuchEntity"))
    client = ctx.client(
        "codecommit",
        creds={"aws_access_key_id": key["AccessKeyId"], "aws_secret_access_key": key["SecretAccessKey"]},
    )
    _retry_until_ok(client.list_repositories, f"ListRepositories for {prefix}")
    return name, client


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A user's identity policy has the user as its implicit principal: one naming a Principal is
    refused, while the same grant without it admits GetFile for that user and no other user.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/auth-and-access-control.html
    """
    iam = ctx.client("iam")
    cc = ctx.client("codecommit")

    repo = ctx.unique_name("sim2real-xsvc-ccprin-")
    arn = cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})["repositoryMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo)))
    partition = arn.split(":")[1]
    cc.put_file(
        repositoryName=repo, branchName="main", filePath="a.txt", fileContent=_CONTENT,
        commitMessage="seed",
    )

    holder, as_holder = _member(ctx, iam, "sim2real-xsvc-ccprin-h-")
    other, as_other = _member(ctx, iam, "sim2real-xsvc-ccprin-o-")

    grant = {"Effect": "Allow", "Action": "codecommit:GetFile", "Resource": arn}
    named = dict(grant, Principal={"AWS": f"arn:{partition}:iam::{ctx.account}:user/{holder}"})
    refused = _code_and_message(
        lambda: iam.put_user_policy(
            UserName=holder,
            PolicyName="read",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [named]}),
        )
    )
    assert refused == ("MalformedPolicyDocument", "Policy document should not specify a principal."), (
        f"PutUserPolicy with a Principal answered {refused!r}"
    )
    absent = _code_and_message(lambda: iam.get_user_policy(UserName=holder, PolicyName="read"))
    assert absent == ("NoSuchEntity", "The user policy with name read cannot be found."), (
        f"the refused policy reads back as {absent!r}"
    )
    pre = _code_and_message(lambda: as_holder.get_file(repositoryName=repo, filePath="a.txt"))
    _assert_denied(pre, holder, arn, "GetFile before any grant")

    iam.put_user_policy(
        UserName=holder,
        PolicyName="read",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [grant]}),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_user_policy(UserName=holder, PolicyName="read"), "NoSuchEntity"))
    read = _retry_until_ok(
        lambda: as_holder.get_file(repositoryName=repo, filePath="a.txt"), "GetFile for the holder"
    )
    assert read["fileContent"] == _CONTENT, f"the holder read {read['fileContent']!r}"

    denied = _code_and_message(lambda: as_other.get_file(repositoryName=repo, filePath="a.txt"))
    _assert_denied(denied, other, arn, "GetFile for the user without the policy")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
