"""get-id-serves-a-caller-whose-iam-policy-denies-it-like-an-unsigned-guest."""
from __future__ import annotations

import json
import re
import time

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-id-serves-a-caller-whose-iam-policy-denies-it-like-an-unsigned-guest"
GROUP = "guest-access"
SERVICES = ["cognito-identity", "iam"]


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _explicit_refusal(fn, expected: tuple[str, str]) -> tuple[str, str]:
    """Poll ``fn``'s refusal, at most 10 reads, until the new user's key and deny reach IAM."""
    pause = 1.0
    got: tuple[str, str] = ("", "")
    for _ in range(10):
        got = _refusal(fn)
        if got == expected or got[0] not in ("AccessDeniedException", "UnrecognizedClientException"):
            return got
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    return got


def _pool_identities(ci, pool_id: str) -> set[str]:
    found: set[str] = set()
    token = None
    while True:
        kwargs = {"IdentityPoolId": pool_id, "MaxResults": 60}
        if token:
            kwargs["NextToken"] = token
        page = ci.list_identities(**kwargs)
        found |= {row["IdentityId"] for row in page.get("Identities", [])}
        token = page.get("NextToken")
        if not token:
            return found


def _retire_user(iam, name: str) -> None:
    for key in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
        iam.delete_access_key(UserName=name, AccessKeyId=key["AccessKeyId"])
    for policy in iam.list_user_policies(UserName=name)["PolicyNames"]:
        iam.delete_user_policy(UserName=name, PolicyName=policy)
    iam.delete_user(UserName=name)


@tags(
    "axis:happy-path",
    "cap:c7",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """GetId is a public API that IAM does not authorize: a user whose policy explicitly denies
    cognito-identity:* is refused DescribeIdentity, yet its signed GetId is served a new guest
    identity exactly as an unsigned GetId is.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/getting-started-identity-pools-application.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    anonymous = ctx.client("cognito-identity", config=Config(signature_version=UNSIGNED))
    iam = ctx.client("iam")
    id_form = rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}"

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_public_getid_"),
        AllowUnauthenticatedIdentities=True,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(id_form, pool_id), f"CreateIdentityPool returned an id of unexpected form: {pool_id!r}"

    user = ctx.unique_name("sim2real-xsvc-getid-")
    user_arn = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _retire_user(iam, user), "NoSuchEntity"))
    found = re.fullmatch(rf"arn:([^:]+):iam::{ctx.account}:user/{re.escape(user)}", user_arn)
    assert found, f"CreateUser returned an ARN of unexpected form: {user_arn!r}"
    iam.put_user_policy(
        UserName=user,
        PolicyName="deny-identity-pools",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Deny", "Action": "cognito-identity:*", "Resource": "*"}],
        }),
    )
    key = iam.create_access_key(UserName=user)["AccessKey"]
    signed = ctx.client("cognito-identity", creds={
        "aws_access_key_id": key["AccessKeyId"],
        "aws_secret_access_key": key["SecretAccessKey"],
    })

    # No credentials at all: the pool serves a guest identity.
    guest = anonymous.get_id(IdentityPoolId=pool_id)["IdentityId"]
    assert re.fullmatch(id_form, guest), f"the unsigned GetId returned an id of unexpected form: {guest!r}"

    # The explicit deny is in force for the user's signed requests.
    pool_wildcard = f"arn:{found.group(1)}:cognito-identity:{ctx.region}:{ctx.account}:identitypool/"
    expected = (
        "AccessDeniedException",
        f"User: {user_arn} is not authorized to perform: cognito-identity:DescribeIdentity on resource: "
        f"{pool_wildcard} with an explicit deny in an identity-based policy",
    )
    refused = _explicit_refusal(lambda: signed.describe_identity(IdentityId=guest), expected)
    assert refused == expected, f"DescribeIdentity signed by the denied user was answered {refused!r}"

    # The same signer's GetId is not authorized by IAM, so the deny does not stop it.
    served = signed.get_id(IdentityPoolId=pool_id)["IdentityId"]
    assert re.fullmatch(id_form, served) and served != guest, (
        f"GetId signed by the denied user returned {served!r}; a new guest identity was due"
    )

    deadline = time.monotonic() + 60
    while True:
        held = _pool_identities(ci, pool_id)
        if {guest, served} <= held or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert held == {guest, served}, (
        f"the pool holds {len(held)} identities; exactly the unsigned and the signed guest were due "
        f"(unsigned present: {guest in held}, signed present: {served in held})"
    )
    described = ci.describe_identity(IdentityId=served)
    assert described["IdentityId"] == served, (
        f"DescribeIdentity of the identity the denied user obtained read {described!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
