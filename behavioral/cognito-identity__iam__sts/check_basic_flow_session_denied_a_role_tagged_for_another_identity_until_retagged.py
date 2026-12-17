"""basic-flow-session-denied-a-role-tagged-for-another-identity-until-retagged."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "basic-flow-session-denied-a-role-tagged-for-another-identity-until-retagged"
GROUP = "identity-policy-variables"
SERVICES = ["cognito-identity", "iam", "sts"]

_PRINCIPAL = "cognito-identity.amazonaws.com"
_OWNER_TAG = "owner-identity"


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


def _statement(exc: ClientError) -> tuple[str, str]:
    """``(code, message)`` of an IAM denial, the message ending where its per-request pointer begins.

    The pointer carries an authorization id no other call returns, so only its form is checked.
    """
    code = exc.response["Error"]["Code"]
    text = exc.response["Error"].get("Message", "")
    head, _, pointer = text.partition(". Go to ")
    if pointer:
        auth_id = pointer.split()[-1]
        assert auth_id.isalnum() and pointer.endswith(
            f"call the GetRequestAuthorizationDetails API with the following authorization id: {auth_id}"
        ), f"the denial ends in a details pointer of unexpected form: {pointer!r}"
    return code, head


def _refusal(fn) -> tuple[str, str]:
    """The denial ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return _statement(exc)
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _retrying(fn, code: str):
    """``fn()``, retried at most 10 times with backoff while ``code`` answers during IAM propagation."""
    pause = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _refused_once_propagated(fn, expected: tuple[str, str]) -> tuple[str, str]:
    """Poll ``fn`` at most 10 times until it is refused, as a tag change reaches IAM."""
    pause = 1.0
    for _ in range(10):
        try:
            fn()
        except ClientError as exc:
            got = _statement(exc)
            if got == expected:
                return got
            raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    return _refusal(fn)


def _retire_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A basic-flow session carries its token's sub, so a role policy keyed on
    ${cognito-identity.amazonaws.com:sub} lets only the identity a role is tagged for read it:
    another guest's session is denied until the tag names that guest, and then the first is denied.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/iam-roles.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    id_form = rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}"

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_subvar_"),
        AllowUnauthenticatedIdentities=True,
        AllowClassicFlow=True,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(id_form, pool_id), f"CreateIdentityPool returned an id of unexpected form: {pool_id!r}"

    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _PRINCIPAL},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {f"{_PRINCIPAL}:aud": pool_id},
                "ForAnyValue:StringLike": {f"{_PRINCIPAL}:amr": "unauthenticated"},
            },
        }],
    })
    prefix = ctx.unique_name("sim2real-xsvc-subvar-")
    target_name = f"{prefix}-target"
    target_arn = iam.create_role(
        RoleName=target_name, AssumeRolePolicyDocument=trust, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _retire_role(iam, target_name), "NoSuchEntity"))
    found = re.fullmatch(rf"arn:([^:]+):iam::{ctx.account}:role/{re.escape(target_name)}", target_arn)
    assert found, f"CreateRole returned an ARN of unexpected form: {target_arn!r}"

    session_name = f"{prefix}-guest"
    session_role_arn = iam.create_role(
        RoleName=session_name, AssumeRolePolicyDocument=trust, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _retire_role(iam, session_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=session_name,
        PolicyName="read-role-tagged-for-me",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "iam:GetRole",
                "Resource": f"arn:{found.group(1)}:iam::{ctx.account}:role/{prefix}-*",
                "Condition": {
                    "StringEquals": {f"aws:ResourceTag/{_OWNER_TAG}": "${cognito-identity.amazonaws.com:sub}"}
                },
            }],
        }),
    )

    sessions = []
    for n in (1, 2):
        identity_id = ci.get_id(IdentityPoolId=pool_id)["IdentityId"]
        assert re.fullmatch(id_form, identity_id), f"GetId returned an id of unexpected form: {identity_id!r}"
        token = ci.get_open_id_token(IdentityId=identity_id)
        assert token["IdentityId"] == identity_id, f"GetOpenIdToken answered for {token['IdentityId']!r}"
        label = f"guest-{n}"
        assumed = _retrying(lambda t=token["Token"], s=label: sts.assume_role_with_web_identity(
            RoleArn=session_role_arn, RoleSessionName=s, WebIdentityToken=t
        ), "AccessDenied")
        assert assumed["SubjectFromWebIdentityToken"] == identity_id, (
            f"STS read the token's subject as {assumed['SubjectFromWebIdentityToken']!r}"
        )
        assert assumed["Audience"] == pool_id, f"STS read the token's audience as {assumed['Audience']!r}"
        c = assumed["Credentials"]
        sessions.append({
            "identity": identity_id,
            "arn": assumed["AssumedRoleUser"]["Arn"],
            "iam": ctx.client("iam", creds={
                "aws_access_key_id": c["AccessKeyId"],
                "aws_secret_access_key": c["SecretAccessKey"],
                "aws_session_token": c["SessionToken"],
            }),
        })
    first, second = sessions
    for s, label in zip(sessions, ("guest-1", "guest-2")):
        assert re.fullmatch(
            rf"arn:{found.group(1)}:sts::{ctx.account}:assumed-role/{re.escape(session_name)}/{label}", s["arn"]
        ), f"the assumed-role ARN has an unexpected form: {s['arn']!r}"

    def denial(session) -> tuple[str, str]:
        return (
            "AccessDenied",
            f"User: {session['arn']} is not authorized to perform: iam:GetRole on resource: role "
            f"{target_name} because no identity-based policy allows the iam:GetRole action",
        )

    iam.tag_role(RoleName=target_name, Tags=[{"Key": _OWNER_TAG, "Value": first["identity"]}])

    # Positive control: the identity the role is tagged for reads it.
    read = _retrying(lambda: first["iam"].get_role(RoleName=target_name), "AccessDenied")["Role"]
    assert read["Arn"] == target_arn, f"GetRole by the tagged identity's session read {read['Arn']!r}"

    # Another guest of the same pool, through the same role, is denied.
    refused = _refusal(lambda: second["iam"].get_role(RoleName=target_name))
    assert refused == denial(second), f"GetRole by the other guest's session was answered {refused!r}"

    # Retagging for the second guest moves the grant: it reads, and the first is now denied.
    iam.tag_role(RoleName=target_name, Tags=[{"Key": _OWNER_TAG, "Value": second["identity"]}])
    read = _retrying(lambda: second["iam"].get_role(RoleName=target_name), "AccessDenied")["Role"]
    assert read["Arn"] == target_arn, f"GetRole by the retagged identity's session read {read['Arn']!r}"
    tag = {t["Key"]: t["Value"] for t in read.get("Tags", [])}.get(_OWNER_TAG)
    assert tag == second["identity"], "the role read back is not tagged for the second guest"
    moved = _refused_once_propagated(lambda: first["iam"].get_role(RoleName=target_name), denial(first))
    assert moved == denial(first), f"GetRole by the first guest's session after retagging was answered {moved!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
