"""assumed-role-scoped-to-one-pool-update-attributes-on-another-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assumed-role-scoped-to-one-pool-update-attributes-on-another-rejected"
GROUP = "iam-authorization"
SERVICES = ["cognito-idp", "iam", "sts"]

_ACTIONS = ["cognito-idp:AdminUpdateUserAttributes", "cognito-idp:AdminGetUser"]
_SESSION = "sim2real-scoped-admin"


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _while_propagating(fn, denied: str = "AccessDeniedException"):
    """Call ``fn``, retrying ``denied`` while IAM has not yet made a grant or trust effective."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != denied:
                raise
            if attempt == 9:
                raise
        time.sleep(min(2**attempt, 15))
    raise AssertionError("unreachable")


def _policy(pool_arns: list[str]) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": _ACTIONS, "Resource": pool_arns}],
        }
    )


def _new_pool(ctx, idp, label: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    pool = idp.create_user_pool(PoolName=name, UserPoolTags={"sim2real": CHECK})["UserPool"]
    ctx.on_cleanup(
        _teardown(lambda p=pool["Id"]: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException")
    )
    return pool["Id"], pool["Arn"]


def _name_of(idp, pool_id: str, username: str) -> str | None:
    attrs = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]
    return {a["Name"]: a["Value"] for a in attrs}.get("name")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role's temporary credentials carry only the role's policy: a grant on one pool's ARN lets
    the session update a user there, and the same call on another pool is refused and changes nothing
    until the policy names that pool too.
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    granted_id, granted_arn = _new_pool(ctx, idp, "granted")
    other_id, other_arn = _new_pool(ctx, idp, "other")
    username = "scoped-member"
    for pool_id in (granted_id, other_id):
        idp.admin_create_user(
            UserPoolId=pool_id,
            Username=username,
            MessageAction="SUPPRESS",
            UserAttributes=[{"Name": "name", "Value": "before"}],
        )

    role_name = ctx.unique_name("sim2real-xsvc-pool-admin-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    policy_name = "pool-scoped-admin"
    iam.put_role_policy(RoleName=role_name, PolicyName=policy_name, PolicyDocument=_policy([granted_arn]))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name), "NoSuchEntity"
        )
    )

    creds = _while_propagating(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"],
        "AccessDenied",
    )
    scoped = ctx.client(
        "cognito-idp",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )

    # Positive control: the pool the policy names accepts the session's update.
    # A just-issued session token can be unrecognised for a moment before the grant is evaluated.
    _while_propagating(
        lambda: _while_propagating(
            lambda: scoped.admin_update_user_attributes(
                UserPoolId=granted_id,
                Username=username,
                UserAttributes=[{"Name": "name", "Value": "granted"}],
            )
        ),
        "UnrecognizedClientException",
    )
    granted_name = _name_of(idp, granted_id, username)
    assert granted_name == "granted", f"the granted pool's user carries name {granted_name!r}"

    code, message = _refusal(
        lambda: scoped.admin_update_user_attributes(
            UserPoolId=other_id, Username=username, UserAttributes=[{"Name": "name", "Value": "leaked"}]
        )
    )
    caller = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION}"
    action = "cognito-idp:AdminUpdateUserAttributes"
    expected = (
        f"User: {caller} is not authorized to perform: {action} on resource: {other_arn} "
        f"because no identity-based policy allows the {action} action"
    )
    assert code == "AccessDeniedException", f"an update on the ungranted pool answered {code!r}"
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"
    untouched = _name_of(idp, other_id, username)
    assert untouched == "before", f"the refused update still changed name to {untouched!r}"

    iam.put_role_policy(
        RoleName=role_name, PolicyName=policy_name, PolicyDocument=_policy([granted_arn, other_arn])
    )
    _while_propagating(
        lambda: scoped.admin_update_user_attributes(
            UserPoolId=other_id, Username=username, UserAttributes=[{"Name": "name", "Value": "widened"}]
        )
    )
    widened = _name_of(idp, other_id, username)
    assert widened == "widened", f"after the policy named the pool, name is {widened!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
