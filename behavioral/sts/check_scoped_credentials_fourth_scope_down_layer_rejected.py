"""scoped-credentials-fourth-scope-down-layer-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scoped-credentials-fourth-scope-down-layer-rejected"
GROUP = "credential-issuance"
SERVICES = ["sts"]

_LAYER = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetScopedCredentials", "sts:GetCallerIdentity"],
        "Resource": "*",
    }],
})


def _refused_with(call) -> tuple[str, str, int]:
    """Code, message and status of the refusal ``call`` raises; issued credentials fail the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"another layer was issued: ScopedPoliciesCount {answer.get('ScopedPoliciesCount')!r}")


def _await_grant(ctx, call, attempts: int = 8):
    """``call`` repeated with backoff while AccessDenied shows a fresh role or grant is not live yet."""
    nap = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            spare = ctx.time_left()
            spare = 300.0 if spare is None else spare
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == attempts - 1 or spare < nap + 45:
                raise
        time.sleep(nap)
        nap = min(nap * 2, 16.0)
    raise AssertionError("unreachable")


def _client(ctx, creds: dict):
    return ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A session scoped down three times by GetScopedCredentials is refused a fourth Policy layer,
    while a duration-only call on it and a third layer from its parent are still issued.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_GetScopedCredentials.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role_name = ctx.unique_name("sim2real-scope-layers-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    })
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=trust, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]

    def _unmake_role(name=role_name):
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_unmake_role)

    iam.put_role_policy(RoleName=role_name, PolicyName="layering", PolicyDocument=_LAYER)

    def _unmake_policy(name=role_name):
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="layering")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_unmake_policy)

    session_name = ctx.unique_name("sim2real-layers-")
    base = _await_grant(ctx, lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name))
    identity = base["AssumedRoleUser"]["Arn"]

    first = _await_grant(ctx, lambda: _client(ctx, base["Credentials"]).get_scoped_credentials(Policy=_LAYER))
    second = _client(ctx, first["Credentials"]).get_scoped_credentials(Policy=_LAYER)
    third = _client(ctx, second["Credentials"]).get_scoped_credentials(Policy=_LAYER)
    counts = [r["ScopedPoliciesCount"] for r in (first, second, third)]
    assert counts == [1, 2, 3], f"three nested layers counted {counts!r}"
    capped = _client(ctx, third["Credentials"])
    assert capped.get_caller_identity()["Arn"] == identity, "three layers changed the session's identity"

    got = _refused_with(lambda: capped.get_scoped_credentials(Policy=_LAYER))
    want = (
        "ValidationError",
        "Credentials have reached the maximum scope down limit and cannot be scoped down further.",
        400,
    )
    assert got == want, f"a fourth layer gave {got!r}, expected {want!r}"

    # Without a Policy no layer is appended, so the capped session still narrows its lifetime.
    shorter = capped.get_scoped_credentials(DurationSeconds=900)
    assert shorter["ScopedPoliciesCount"] == 3, f"a duration-only call counts {shorter['ScopedPoliciesCount']!r}"
    assert shorter["SessionInfo"]["Arn"] == identity, "SessionInfo.Arn changed on the capped session"

    # Legal neighbour: the third layer's parent still adds one, so the refusal is the count alone.
    sibling = _client(ctx, second["Credentials"]).get_scoped_credentials(Policy=_LAYER)
    assert sibling["ScopedPoliciesCount"] == 3, f"a second third layer counts {sibling['ScopedPoliciesCount']!r}"
    again = _refused_with(lambda: _client(ctx, sibling["Credentials"]).get_scoped_credentials(Policy=_LAYER))
    assert again == want, f"a fourth layer on the sibling gave {again!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
