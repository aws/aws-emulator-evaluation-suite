"""identity-type-picks-the-role-iam-enforces-and-the-other-role-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "identity-type-picks-the-role-iam-enforces-and-the-other-role-denied"
GROUP = "role-selection"
SERVICES = ["cognito-identity", "iam"]

_SESSION = "CognitoIdentityCredentials"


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
    """``(code, message)`` of the refusal ``fn`` raises, the message without IAM's
    per-request authorization pointer, whose form is checked here; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        raise AssertionError(f"the call was expected to be refused but answered {answer!r}")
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


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _until_accepted(fn, *transient: str, tries: int = 10):
    """Call ``fn`` until it stops raising a ``transient`` code (a role, policy or new session
    still propagating)."""
    for attempt in range(tries):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in transient or attempt == tries - 1:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _role_for(iam, ctx, pool_id: str, amr: str, check: str) -> tuple[str, str]:
    """A role trusting this pool's ``amr`` identities, allowed only iam:GetRole on itself."""
    name = ctx.unique_name(f"sim2real-xsvc-{amr[:5]}-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Federated": "cognito-identity.amazonaws.com"},
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {"cognito-identity.amazonaws.com:aud": pool_id},
                    "ForAnyValue:StringLike": {"cognito-identity.amazonaws.com:amr": amr},
                },
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": check}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: _drop_role(iam, n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole answered an ARN of unexpected form: {arn!r}"
    )
    iam.put_role_policy(
        RoleName=name,
        PolicyName="read-only-itself",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "iam:GetRole", "Resource": arn}],
        }),
    )
    return name, arn


def _session(ci, ctx, identity_id: str, logins: dict | None) -> dict:
    """The credentials the pool vends for ``identity_id``, as client keyword arguments."""
    kwargs = {"IdentityId": identity_id}
    if logins:
        kwargs["Logins"] = logins
    answer = _until_accepted(
        lambda: ci.get_credentials_for_identity(**kwargs), "InvalidIdentityPoolConfigurationException"
    )
    assert answer["IdentityId"] == identity_id, (
        f"credentials were vended for {answer['IdentityId']!r}, not the identity asked for"
    )
    c = answer["Credentials"]
    return {
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretKey"],
        "aws_session_token": c["SessionToken"],
    }


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A guest identity's credentials are a session of the unauthenticated role, held to the guest
    session policy at IAM; a developer-authenticated identity, and the same guest once linked to a
    developer login, get the authenticated role, whose policy IAM applies and nothing more.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/iam-roles.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/role-based-access-control.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    developer = f"signin.{ctx.unique_name('sim2real.kind.')}"

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_kind_"),
        AllowUnauthenticatedIdentities=True,
        DeveloperProviderName=developer,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}", pool_id), (
        f"the identity pool id has an unexpected form: {pool_id!r}"
    )

    guest_role, guest_arn = _role_for(iam, ctx, pool_id, "unauthenticated", CHECK)
    member_role, member_arn = _role_for(iam, ctx, pool_id, "authenticated", CHECK)
    partition = member_arn.split(":")[1]
    ci.set_identity_pool_roles(
        IdentityPoolId=pool_id, Roles={"unauthenticated": guest_arn, "authenticated": member_arn}
    )
    roles = ci.get_identity_pool_roles(IdentityPoolId=pool_id)["Roles"]
    assert roles == {"unauthenticated": guest_arn, "authenticated": member_arn}, (
        f"GetIdentityPoolRoles read {roles!r}"
    )

    def session_arn(role: str) -> str:
        return f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"

    # A developer-authenticated identity: the authenticated role, and its policy only.
    minted = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={developer: ctx.unique_name("member-")}
    )
    member_id = minted["IdentityId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}", member_id), (
        f"the developer identity id has an unexpected form: {member_id!r}"
    )
    iam_member = ctx.client(
        "iam", creds=_session(ci, ctx, member_id, {"cognito-identity.amazonaws.com": minted["Token"]})
    )
    own = _until_accepted(lambda: iam_member.get_role(RoleName=member_role), "AccessDenied", "InvalidClientTokenId")["Role"]
    assert own["Arn"] == member_arn, f"the authenticated session read role {own['Arn']!r}"
    other = _denied(lambda: iam_member.get_role(RoleName=guest_role))
    assert other == (
        "AccessDenied",
        f"User: {session_arn(member_role)} is not authorized to perform: iam:GetRole on resource: "
        f"role {guest_role} because no identity-based policy allows the iam:GetRole action",
    ), f"the authenticated session reading the guest role was answered {other!r}"

    # A guest identity: the unauthenticated role, whose session the guest policy keeps off IAM.
    guest_id = ci.get_id(IdentityPoolId=pool_id)["IdentityId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}", guest_id), (
        f"GetId answered a guest identity id of unexpected form: {guest_id!r}"
    )
    assert guest_id != member_id, "the guest was handed the developer identity's id"
    iam_guest = ctx.client("iam", creds=_session(ci, ctx, guest_id, None))
    # A new session can be unknown to IAM for a moment; wait that out, never the denial itself.
    for attempt in range(10):
        blocked = _denied(lambda: iam_guest.get_role(RoleName=guest_role))
        if blocked[0] != "InvalidClientTokenId":
            break
        time.sleep(min(2 ** attempt, 8))
    assert blocked == (
        "AccessDenied",
        f"User: {session_arn(guest_role)} is not authorized to perform: iam:GetRole on resource: "
        f"role {guest_role} because no session policy allows the iam:GetRole action",
    ), f"the guest session reading its own role was answered {blocked!r}"

    # The same guest linked to a developer login is now authenticated: the other role is chosen.
    linked = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, IdentityId=guest_id, Logins={developer: ctx.unique_name("upgraded-")}
    )
    assert linked["IdentityId"] == guest_id, (
        f"linking the guest to a developer login moved it to {linked['IdentityId']!r}"
    )
    iam_linked = ctx.client(
        "iam", creds=_session(ci, ctx, guest_id, {"cognito-identity.amazonaws.com": linked["Token"]})
    )
    upgraded = _until_accepted(lambda: iam_linked.get_role(RoleName=member_role), "AccessDenied", "InvalidClientTokenId")["Role"]
    assert upgraded["Arn"] == member_arn, f"the linked identity's session read role {upgraded['Arn']!r}"
    still_denied = _denied(lambda: iam_linked.get_role(RoleName=guest_role))
    assert still_denied == (
        "AccessDenied",
        f"User: {session_arn(member_role)} is not authorized to perform: iam:GetRole on resource: "
        f"role {guest_role} because no identity-based policy allows the iam:GetRole action",
    ), f"the linked identity's session reading the guest role was answered {still_denied!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
