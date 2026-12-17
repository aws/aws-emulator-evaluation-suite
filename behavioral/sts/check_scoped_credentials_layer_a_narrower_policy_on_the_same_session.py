"""scoped-credentials-layer-a-narrower-policy-on-the-same-session."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scoped-credentials-layer-a-narrower-policy-on-the-same-session"
GROUP = "credential-issuance"
SERVICES = ["sts"]

_ACCESS_KEY = re.compile(r"^ASIA[A-Z0-9]{16}$")
_SESSION_S = 3600
_LAYER_S = 1800
_TOLERANCE_S = 5


def _error(fn) -> tuple[str, str]:
    """The (Error.Code, Error.Message) ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _session_policy_denial(message: str, arn: str, action: str, role: str) -> str:
    """The AccessDenied text for an IAM action no session policy allows, built from known values;
    the console link and the per-request authorization id are taken from ``message`` as masked."""
    link = re.search(r" Go to (https://\S+) for complete details", message)
    auth_id = message.rsplit(" ", 1)[-1]
    assert re.fullmatch(r"[a-z0-9]{8,64}", auth_id), f"authorization id of length {len(auth_id)}"
    return (
        f"User: {arn} is not authorized to perform: iam:{action} on resource: role {role} "
        f"because no session policy allows the iam:{action} action. "
        f"Go to {link.group(1) if link else '<no console link>'} for complete details, or call the "
        f"GetRequestAuthorizationDetails API with the following authorization id: {auth_id}"
    )


def _retry(ctx, fn, codes: tuple[str, ...], attempts: int = 8):
    """Call ``fn`` until it stops raising one of ``codes``, which IAM propagation may produce."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            left = ctx.time_left()
            left = 600.0 if left is None else left
            last = attempt == attempts - 1 or left < delay + 60
            if exc.response["Error"]["Code"] not in codes or last:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _client(ctx, creds: dict, service: str):
    return ctx.client(
        service,
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )


def _check_layer(resp: dict, label: str, count: int, arn: str, session_id: str, source: str) -> None:
    """One scope-down layer: fresh credentials of the same session, its source identity and count."""
    assert resp["ScopedPoliciesCount"] == count, f"{label}: ScopedPoliciesCount {resp['ScopedPoliciesCount']!r}"
    assert resp["SessionInfo"]["Arn"] == arn, (
        f"{label}: SessionInfo.Arn {resp['SessionInfo']['Arn']!r} is not the calling session's ARN"
    )
    assert resp["SessionInfo"]["ScopedSessionId"] == session_id, (
        f"{label}: ScopedSessionId {resp['SessionInfo']['ScopedSessionId']!r} is not the session's id"
    )
    assert resp.get("SourceIdentity") == source, (
        f"{label}: SourceIdentity {resp.get('SourceIdentity')!r}, expected the value set at AssumeRole"
    )
    creds = resp["Credentials"]
    assert _ACCESS_KEY.match(creds["AccessKeyId"]), (
        f"{label}: AccessKeyId has length {len(creds['AccessKeyId'])} and does not match ASIA..."
    )
    assert creds["SecretAccessKey"] and creds["SessionToken"], f"{label}: a credential part is empty"
    size = resp["SessionTokenSize"]
    assert size == len(creds["SessionToken"].encode()), (
        f"{label}: SessionTokenSize {size!r} differs from the token's {len(creds['SessionToken'])} bytes"
    )


@tags("axis:happy-path", "cap:c7", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetScopedCredentials keeps the session's ARN, id and source identity, counts each scope-down
    layer, refuses on a layer's credentials an action an earlier layer allows but that layer drops,
    and sets the expiration to DurationSeconds or, without it, the calling credentials' expiration."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    role_name = ctx.unique_name("sim2real-behav-scoped-")
    session_name = ctx.unique_name("sim2real-behav-sess-")
    source_identity = ctx.unique_name("sim2real-src-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": ["sts:AssumeRole", "sts:SetSourceIdentity"],
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop_role(name=role_name):
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop_role)

    role_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "sts:GetScopedCredentials", "Resource": "*"},
            {"Effect": "Allow", "Action": ["iam:GetRole", "iam:ListRoleTags"], "Resource": role_arn},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="scoped-session", PolicyDocument=json.dumps(role_policy))

    def _drop_policy(name=role_name):
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="scoped-session")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop_policy)

    assumed = _retry(
        ctx, lambda: sts.assume_role(
            RoleArn=role_arn, RoleSessionName=session_name, SourceIdentity=source_identity,
            DurationSeconds=_SESSION_S,
        ),
        ("AccessDenied",),
    )
    parent = assumed["Credentials"]
    assumed_arn = assumed["AssumedRoleUser"]["Arn"]
    assumed_id = assumed["AssumedRoleUser"]["AssumedRoleId"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:sts::{ctx.account}:assumed-role/{re.escape(role_name)}/{re.escape(session_name)}",
        assumed_arn,
    ), (
        f"AssumeRole returned an ARN of length {len(assumed_arn)} not naming the role and session"
    )

    parent_sts = _client(ctx, parent, "sts")
    parent_iam = _client(ctx, parent, "iam")
    # The session's inline policy may take a moment to apply to a fresh session.
    tags_seen = _retry(ctx, lambda: parent_iam.list_role_tags(RoleName=role_name), ("AccessDenied",))
    assert tags_seen["Tags"] == [{"Key": "sim2real", "Value": CHECK}], f"parent tags {tags_seen['Tags']!r}"

    layer_one = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["iam:GetRole", "sts:GetScopedCredentials"],
            "Resource": "*",
        }],
    }
    first = _retry(
        ctx, lambda: parent_sts.get_scoped_credentials(
            Policy=json.dumps(layer_one), DurationSeconds=_LAYER_S,
            ScopedSessionDescription="read the role only",
        ),
        ("AccessDenied",),
    )
    _check_layer(first, "first layer", 1, assumed_arn, assumed_id, source_identity)
    first_creds = first["Credentials"]
    assert first_creds["AccessKeyId"] != parent["AccessKeyId"], "the scoped key reuses the parent's"
    # Both expirations are the target's own: the layer, issued after the session, for _LAYER_S.
    outlives = (parent["Expiration"] - first_creds["Expiration"]).total_seconds()
    assert 0 < outlives <= _SESSION_S - _LAYER_S + _TOLERANCE_S, (
        f"the {_SESSION_S} s session expires {outlives:.0f} s after its {_LAYER_S} s first layer"
    )

    first_sts = _client(ctx, first_creds, "sts")
    first_iam = _client(ctx, first_creds, "iam")
    who = _retry(ctx, first_sts.get_caller_identity, ("InvalidClientTokenId",))
    assert who["Arn"] == assumed_arn, f"scoped credentials authenticate as {who['Arn']!r}"
    assert who["UserId"] == assumed_id, f"scoped credentials carry UserId {who['UserId']!r}"
    got = first_iam.get_role(RoleName=role_name)["Role"]
    assert got["Arn"] == role_arn, f"GetRole through the scoped layer returned {got['Arn']!r}"

    code, message = _error(lambda: first_iam.list_role_tags(RoleName=role_name))
    expected = _session_policy_denial(message, assumed_arn, "ListRoleTags", role_name)
    assert (code, message) == ("AccessDenied", expected), (
        f"ListRoleTags outside the scope-down layer gave {code!r}: {message!r}"
    )
    still = parent_iam.list_role_tags(RoleName=role_name)["Tags"]
    assert still == [{"Key": "sim2real", "Value": CHECK}], f"parent session lost access: {still!r}"

    # The second layer drops iam:GetRole, which the role and the first layer both allow.
    layer_two = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:GetScopedCredentials", "Resource": "*"}],
    }
    second = first_sts.get_scoped_credentials(Policy=json.dumps(layer_two))
    _check_layer(second, "second layer", 2, assumed_arn, assumed_id, source_identity)
    assert second["Credentials"]["Expiration"] == first_creds["Expiration"], (
        f"second layer without DurationSeconds expires at {second['Credentials']['Expiration']}, "
        f"not the calling layer's {first_creds['Expiration']}"
    )
    second_sts = _client(ctx, second["Credentials"], "sts")
    second_iam = _client(ctx, second["Credentials"], "iam")
    # Positive control: the one action the second layer keeps still works on its credentials.
    third = _retry(
        ctx, lambda: second_sts.get_scoped_credentials(Policy=json.dumps(layer_two)), ("InvalidClientTokenId",)
    )
    _check_layer(third, "third layer", 3, assumed_arn, assumed_id, source_identity)
    # Each layer carries one more policy in its token, so the token's share of its limit grows.
    shares = [r["SessionTokenUtilization"] for r in (first, second, third)]
    assert 0 < shares[0] <= shares[1] <= shares[2] <= 100, f"SessionTokenUtilization by layer {shares!r}"
    code, message = _error(lambda: second_iam.get_role(RoleName=role_name))
    expected = _session_policy_denial(message, assumed_arn, "GetRole", role_name)
    assert (code, message) == ("AccessDenied", expected), (
        f"GetRole through the second layer gave {code!r}: {message!r}"
    )
    again = first_iam.get_role(RoleName=role_name)["Role"]
    assert again["Arn"] == role_arn, f"GetRole through the first layer now returns {again['Arn']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
