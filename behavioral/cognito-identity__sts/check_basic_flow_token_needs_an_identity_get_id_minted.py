"""basic-flow-token-needs-an-identity-get-id-minted."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "basic-flow-token-needs-an-identity-get-id-minted"
GROUP = "basic-flow"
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


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The basic flow runs GetId, GetOpenIdToken, then STS: each guest GetId mints its own
    identity that STS reports as the session's subject, and GetOpenIdToken for an identity id
    GetId never returned is refused with ResourceNotFoundException.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_order").replace("-", "_"),
        AllowUnauthenticatedIdentities=True,
        AllowClassicFlow=True,
        IdentityPoolTags={"sim2real": _LABEL},
    )["IdentityPoolId"]
    _region_id(ctx, pool_id, "CreateIdentityPool's pool id")
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-order-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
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
        }),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    # The pool id has the identity id form; no identity of the pool carries it.
    never_minted = f"{ctx.region}:{pool_id.split(':', 1)[1]}"
    missing = _refused(lambda: ci.get_open_id_token(IdentityId=never_minted))
    assert missing == ("ResourceNotFoundException", f"Identity '{never_minted}' not found."), (
        f"GetOpenIdToken for an id GetId never returned answered {missing!r}"
    )

    first = _region_id(ctx, ci.get_id(IdentityPoolId=pool_id)["IdentityId"],
                       "the first GetId's identity id")
    second = _region_id(ctx, ci.get_id(IdentityPoolId=pool_id)["IdentityId"],
                        "the second GetId's identity id")
    assert first != second, "two guest GetId calls returned the same identity id"

    subjects = []
    for index, identity_id in enumerate((first, second)):
        minted = ci.get_open_id_token(IdentityId=identity_id)
        assert minted["IdentityId"] == identity_id, (
            f"GetOpenIdToken answered for {minted['IdentityId']!r}, not the id GetId returned"
        )
        got = _eventually(lambda t=minted["Token"], i=index: sts.assume_role_with_web_identity(
            RoleArn=role_arn, RoleSessionName=f"guest{i}", WebIdentityToken=t),
            ("AccessDenied",))
        assert got["Audience"] == pool_id, f"STS saw audience {got['Audience']!r}"
        subjects.append(got["SubjectFromWebIdentityToken"])
    assert subjects == [first, second], (
        f"STS subjects {subjects!r} do not follow the identities GetId minted"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
