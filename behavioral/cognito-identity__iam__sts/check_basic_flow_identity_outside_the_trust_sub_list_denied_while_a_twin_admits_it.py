"""basic-flow-identity-outside-the-trust-sub-list-denied-while-a-twin-admits-it."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "basic-flow-identity-outside-the-trust-sub-list-denied-while-a-twin-admits-it"
GROUP = "basic-flow"
SERVICES = ["cognito-identity", "iam", "sts"]

# A new role's trust policy reaches STS a little after IAM accepts it.
_UNSETTLED = ("AccessDenied", "InvalidIdentityToken")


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


def _denied(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises, the message without any per-request
    authorization pointer, whose form is checked here; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        raise AssertionError(f"the call was expected to be refused but answered {sorted(answer)!r}")
    head, sep, pointer = message.partition(". Go to ")
    if sep:
        request_id = pointer.rsplit(" ", 1)[-1]
        tail = (
            f"/authorization-details/{request_id} for complete details, or call the "
            f"GetRequestAuthorizationDetails API with the following authorization id: {request_id}"
        )
        assert request_id.isalnum() and pointer.endswith(tail), (
            f"the denial ends in an authorization pointer of unexpected form: {pointer!r}"
        )
    return code, head


def _claims(token: str) -> dict:
    """The payload of a compact JWT, decoded without verifying its signature."""
    parts = token.split(".")
    assert len(parts) == 3, f"the identity pool token has {len(parts)} dot-separated parts, not 3"
    body = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(body))


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _trust(pool_id: str, subs: list[str]) -> str:
    """Trust this pool's guests whose identity id is one of ``subs``."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": "cognito-identity.amazonaws.com"},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {
                    "cognito-identity.amazonaws.com:aud": pool_id,
                    "cognito-identity.amazonaws.com:sub": subs,
                },
                "ForAnyValue:StringLike": {"cognito-identity.amazonaws.com:amr": "unauthenticated"},
            },
        }],
    })


def _assume_settled(fn, label: str, *, tries: int = 10):
    """``fn()`` retried with backoff while a new role's trust policy propagates."""
    for attempt in range(tries):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in _UNSETTLED:
                raise
            if attempt == tries - 1:
                raise AssertionError(f"{label} was still refused with {code!r} after {tries} attempts") from exc
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """In the basic flow, GetId gives each guest its own identity id and GetOpenIdToken puts it in
    the token's sub; STS refuses a guest's token for a role whose trust lists only the other id,
    while a twin role listing both ids admits that same token.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/iam-roles.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_classic_"),
        AllowUnauthenticatedIdentities=True,
        AllowClassicFlow=True,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}", pool_id), (
        f"the identity pool id has an unexpected form: {pool_id!r}"
    )

    tokens = {}
    for label in ("first", "second"):
        identity = ci.get_id(IdentityPoolId=pool_id)["IdentityId"]
        assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}", identity), (
            f"GetId answered the {label} guest an id of unexpected form: {identity!r}"
        )
        issued = ci.get_open_id_token(IdentityId=identity)
        assert issued["IdentityId"] == identity, (
            f"GetOpenIdToken for the {label} guest named another identity"
        )
        claims = _claims(issued["Token"])
        assert claims.get("sub") == identity and claims.get("aud") == pool_id, (
            f"the {label} guest's token does not carry its identity id as sub and the pool id as aud"
        )
        assert "unauthenticated" in claims.get("amr", []), (
            f"the {label} guest's token carries amr {claims.get('amr')!r}"
        )
        tokens[label] = (identity, issued["Token"])
    first_id, first_token = tokens["first"]
    second_id, second_token = tokens["second"]
    assert first_id != second_id, "GetId handed two guests the same identity id"

    roles = {}
    for label, subs in (("narrow", [first_id]), ("wide", [first_id, second_id])):
        name = ctx.unique_name(f"sim2real-xsvc-{label}-")
        arn = iam.create_role(
            RoleName=name,
            AssumeRolePolicyDocument=_trust(pool_id, subs),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda n=name: _drop_role(iam, n), "NoSuchEntity"))
        found = re.fullmatch(rf"arn:([^:]+):iam::{ctx.account}:role/{re.escape(name)}", arn)
        assert found, f"CreateRole answered an ARN of unexpected form: {arn!r}"
        roles[label] = (arn, f"arn:{found.group(1)}:sts::{ctx.account}:assumed-role/{name}/")

    def assume(label: str, token: str, session: str):
        return sts.assume_role_with_web_identity(
            RoleArn=roles[label][0], RoleSessionName=session, WebIdentityToken=token
        )

    # Positive control: the first guest, listed by both roles, assumes each of them.
    for label in ("narrow", "wide"):
        granted = _assume_settled(lambda lb=label: assume(lb, first_token, "first-guest"), f"the first guest ({label})")
        assert granted["AssumedRoleUser"]["Arn"] == roles[label][1] + "first-guest", (
            f"the first guest assumed {granted['AssumedRoleUser']['Arn']!r} for the {label} role"
        )
        assert granted["SubjectFromWebIdentityToken"] == first_id, (
            f"STS read another subject from the first guest's token for the {label} role"
        )

    # The twin listing the second id admits the second guest's token.
    admitted = _assume_settled(lambda: assume("wide", second_token, "second-guest"), "the second guest (wide)")
    assert admitted["AssumedRoleUser"]["Arn"] == roles["wide"][1] + "second-guest", (
        f"the second guest assumed {admitted['AssumedRoleUser']['Arn']!r} for the wide role"
    )
    assert admitted["SubjectFromWebIdentityToken"] == second_id, (
        "STS read another subject from the second guest's token for the wide role"
    )

    # The same token, same pool and amr, for the role whose trust does not list its sub.
    refused = _denied(lambda: assume("narrow", second_token, "second-guest"))
    assert refused == ("AccessDenied", "Not authorized to perform sts:AssumeRoleWithWebIdentity"), (
        f"the second guest's AssumeRoleWithWebIdentity for the narrow role was answered {refused!r}"
    )
    narrow_trust = iam.get_role(RoleName=roles["narrow"][0].rsplit("/", 1)[-1])["Role"]["AssumeRolePolicyDocument"]
    listed = narrow_trust["Statement"][0]["Condition"]["StringEquals"]["cognito-identity.amazonaws.com:sub"]
    assert listed in (first_id, [first_id]), "the narrow role's trust no longer lists only the first guest"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
