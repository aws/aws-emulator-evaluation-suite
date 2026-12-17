"""basic-flow-one-guest-token-redeems-at-each-role-the-app-names."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "basic-flow-one-guest-token-redeems-at-each-role-the-app-names"
GROUP = "role-selection"
SERVICES = ["cognito-identity", "sts"]

_FED = "cognito-identity.amazonaws.com"
_LABEL = "cognito-identity__sts"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _region_id(ctx, value: str, what: str) -> str:
    """``value``, asserted to be the Region-prefixed UUID Cognito gives pools and identities."""
    assert re.fullmatch(re.escape(ctx.region) + ":" + _UUID, value), (
        f"{what} is not a Region-prefixed UUID: {value!r}"
    )
    return value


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


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises, naming its result."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _eventually(fn, waiting_on: tuple[str, ...]):
    """``fn()``, retried up to 10 times with backoff while a new role's trust propagates."""
    pause = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in waiting_on or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """In the basic flow the app picks the role: one GetOpenIdToken token is redeemed at each of
    two roles trusting the pool, each session signing as the role named, while the pool with no
    roles of its own refuses GetCredentialsForIdentity for that identity.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_pick").replace("-", "_"),
        AllowUnauthenticatedIdentities=True,
        AllowClassicFlow=True,
        IdentityPoolTags={"sim2real": _LABEL},
    )["IdentityPoolId"]
    _region_id(ctx, pool_id, "CreateIdentityPool's pool id")
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _FED},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {f"{_FED}:aud": pool_id},
                "ForAnyValue:StringLike": {f"{_FED}:amr": "unauthenticated"},
            },
        }],
    })
    names = [ctx.unique_name("sim2real-xsvc-pick-a-"), ctx.unique_name("sim2real-xsvc-pick-b-")]
    arns = []
    for name in names:
        arns.append(iam.create_role(
            RoleName=name, AssumeRolePolicyDocument=trust,
            Tags=[{"Key": "sim2real", "Value": _LABEL}],
        )["Role"]["Arn"])
        ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    identity_id = _region_id(ctx, ci.get_id(IdentityPoolId=pool_id)["IdentityId"],
                             "GetId's identity id")
    token = ci.get_open_id_token(IdentityId=identity_id)
    assert token["IdentityId"] == identity_id, (
        f"GetOpenIdToken answered for {token['IdentityId']!r}, not the identity asked for"
    )

    for name, arn in zip(names, arns):
        got = _eventually(lambda a=arn: sts.assume_role_with_web_identity(
            RoleArn=a, RoleSessionName="picked", WebIdentityToken=token["Token"]),
            ("AccessDenied",))
        assert got["SubjectFromWebIdentityToken"] == identity_id, (
            f"STS saw subject {got['SubjectFromWebIdentityToken']!r} at the role the app named"
        )
        assert got["Audience"] == pool_id, f"STS saw audience {got['Audience']!r}"
        creds = got["Credentials"]
        caller = ctx.client("sts", creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        }).get_caller_identity()
        partition = arn.split(":")[1]
        expected = f"arn:{partition}:sts::{ctx.account}:assumed-role/{name}/picked"
        assert caller["Arn"] == expected, (
            f"the session for the role the app named signs as {caller['Arn']!r}"
        )

    pooled = _refused(lambda: ci.get_credentials_for_identity(IdentityId=identity_id))
    assert pooled == (
        "InvalidIdentityPoolConfigurationException",
        "Invalid identity pool configuration. Check assigned IAM roles for this pool.",
    ), f"the pool with no roles answered GetCredentialsForIdentity with {pooled!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
