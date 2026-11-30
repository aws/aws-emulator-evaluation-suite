"""session-tag-abac-read-denied-on-a-secret-tagged-for-another-team."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-tag-abac-read-denied-on-a-secret-tagged-for-another-team"
GROUP = "permissions"
SERVICES = ["iam", "secretsmanager", "sts"]

_POLICY = "read-secrets-of-my-team"
# A fresh role session's token and its role's policy each take a few seconds to be honoured.
_PROPAGATING = frozenset({"AccessDeniedException", "UnrecognizedClientException"})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _session(ctx, role_arn: str, session: str, team: str):
    """A Secrets Manager client signed by a role session carrying the principal tag team=<team>."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            creds = sts.assume_role(
                RoleArn=role_arn, RoleSessionName=session,
                Tags=[{"Key": "team", "Value": team}])["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # a new role's trust exposes nothing to poll
    return ctx.client("secretsmanager", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _read_when_granted(sm, secret_arn: str) -> str:
    """The secret's value, retrying while the new role's policy and session credentials propagate."""
    for attempt in range(10):
        try:
            return sm.get_secret_value(SecretId=secret_arn)["SecretString"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in _PROPAGATING or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # IAM propagation exposes nothing to poll
    raise AssertionError("unreachable")


def _denial(ctx, role: str, session: str, secret_arn: str) -> tuple[str, str]:
    principal = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{session}"
    return ("AccessDeniedException",
            f"User: {principal} is not authorized to perform: secretsmanager:GetSecretValue on "
            f"resource: {secret_arn} because no identity-based policy allows the "
            "secretsmanager:GetSecretValue action")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A role policy matching secretsmanager:ResourceTag/team to ${aws:PrincipalTag/team} lets a
    session tagged team=red read the red secret and refuses it the blue one; a team=blue session
    of the same role gets the opposite answers.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/auth-and-access-abac.html
    """
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-smabac-")

    arns = {}
    for team in ("red", "blue"):
        arn = sm.create_secret(
            Name=f"{base}-{team}", SecretString=f"{team}-team-value",
            Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "team", "Value": team}])["ARN"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException"))
        arns[team] = arn

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": ["sts:AssumeRole", "sts:TagSession"]}]}
    role_arn = iam.create_role(
        RoleName=base, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=base), "NoSuchEntity"))
    iam.put_role_policy(RoleName=base, PolicyName=_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
            "Resource": f"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:{base}-*",
            "Condition": {"StringEquals": {
                "secretsmanager:ResourceTag/team": "${aws:PrincipalTag/team}"}}}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=base, PolicyName=_POLICY), "NoSuchEntity"))

    red = _session(ctx, role_arn, "red-session", "red")
    got = _read_when_granted(red, arns["red"])
    assert got == "red-team-value", f"the red session read {got!r} from the red secret"
    refused = _refusal(lambda: red.get_secret_value(SecretId=arns["blue"]))
    want = _denial(ctx, base, "red-session", arns["blue"])
    assert refused == want, f"the red session reading the blue secret got {refused!r}, want {want!r}"

    blue = _session(ctx, role_arn, "blue-session", "blue")
    got = _read_when_granted(blue, arns["blue"])
    assert got == "blue-team-value", f"the blue session read {got!r} from the blue secret"
    refused = _refusal(lambda: blue.get_secret_value(SecretId=arns["red"]))
    want = _denial(ctx, base, "blue-session", arns["red"])
    assert refused == want, f"the blue session reading the red secret got {refused!r}, want {want!r}"

    untouched = sm.get_secret_value(SecretId=arns["blue"])["SecretString"]
    assert untouched == "blue-team-value", f"the blue secret now holds {untouched!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
