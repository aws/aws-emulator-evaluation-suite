"""version-id-condition-key-refuses-reads-of-any-other-version."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "version-id-condition-key-refuses-reads-of-any-other-version"
GROUP = "authorization"
SERVICES = ["secretsmanager"]
VERSION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _drop_role(iam, role: str, policy: str) -> None:
    """Remove the inline policy, then the role itself."""
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refused call; a call that succeeds raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _with_backoff(fn, retry_codes: set[str], what: str):
    """``fn()`` retried on ``retry_codes`` while new IAM state propagates; 10 attempts at most."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in retry_codes or attempt == 9:
                raise AssertionError(f"{what} still failed with {code!r} after propagation") from exc
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"{what} never succeeded")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A GetSecretValue grant conditioned on secretsmanager:VersionId serves only the named version:
    a read of the current version, by id or with no selector, is refused with AccessDeniedException.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_secretsmanager.html
    """
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")

    name = ctx.unique_name("sim2real-smvid-")
    created = sm.create_secret(
        Name=name, SecretString="pinned-version-text",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn, pinned = created["ARN"], created["VersionId"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:"
        rf"{re.escape(name)}-[A-Za-z0-9]{{6}}", arn), f"CreateSecret returned ARN {arn!r}"
    assert VERSION_ID.fullmatch(pinned), f"CreateSecret returned version id {pinned!r}"
    current = sm.put_secret_value(SecretId=arn, SecretString="newer-version-text")["VersionId"]
    assert VERSION_ID.fullmatch(current), f"PutSecretValue returned version id {current!r}"
    assert current != pinned, f"PutSecretValue reused the first version id {current!r}"

    role = ctx.unique_name("sim2real-smvid-")
    policy_name = "pinned-version-read"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r, policy_name))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": arn,
        "Condition": {"StringEquals": {"secretsmanager:VersionId": pinned}}}]}
    iam.put_role_policy(RoleName=role, PolicyName=policy_name, PolicyDocument=json.dumps(grant))

    sts = ctx.client("sts")
    session = _with_backoff(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="pinned-reader")["Credentials"],
        {"AccessDenied"}, "AssumeRole on the new role")
    creds = {"aws_access_key_id": session["AccessKeyId"],
             "aws_secret_access_key": session["SecretAccessKey"],
             "aws_session_token": session["SessionToken"]}
    caller = _with_backoff(lambda: ctx.client("sts", creds=creds).get_caller_identity()["Arn"],
                           {"InvalidClientTokenId"}, "GetCallerIdentity with the new session")
    as_role = ctx.client("secretsmanager", creds=creds)

    # The positive control: the grant's own version is served once the policy is in force.
    served = _with_backoff(
        lambda: as_role.get_secret_value(SecretId=arn, VersionId=pinned),
        {"AccessDeniedException"}, "GetSecretValue of the granted version")
    assert (served["VersionId"], served["SecretString"]) == (pinned, "pinned-version-text"), (
        f"the granted read returned version and value {served['VersionId']!r}, "
        f"{served['SecretString']!r}"
    )

    denied = (
        f"User: {caller} is not authorized to perform: secretsmanager:GetSecretValue on "
        f"resource: {arn} because no identity-based policy allows the "
        f"secretsmanager:GetSecretValue action"
    )
    by_other_id = _refusal(lambda: as_role.get_secret_value(SecretId=arn, VersionId=current))
    assert by_other_id == ("AccessDeniedException", denied), (
        f"a read naming the current version id gave {by_other_id!r}"
    )
    no_selector = _refusal(lambda: as_role.get_secret_value(SecretId=arn))
    assert no_selector == ("AccessDeniedException", denied), (
        f"a read naming no version gave {no_selector!r}"
    )
    # AWSPREVIOUS now labels the granted version, but the request names a stage, not its id.
    by_stage = _refusal(lambda: as_role.get_secret_value(SecretId=arn, VersionStage="AWSPREVIOUS"))
    assert by_stage == ("AccessDeniedException", denied), (
        f"a read of the granted version through its AWSPREVIOUS label gave {by_stage!r}"
    )

    # The grant is unchanged, so the granted version is still served after the refusals.
    again = _with_backoff(lambda: as_role.get_secret_value(SecretId=arn, VersionId=pinned),
                          {"AccessDeniedException"}, "GetSecretValue of the granted version again")
    assert again["SecretString"] == "pinned-version-text", (
        f"the granted version read back {again['SecretString']!r} after the refusals"
    )
    owner_view = sm.get_secret_value(SecretId=arn)
    assert (owner_view["VersionId"], owner_view["SecretString"]) == (current, "newer-version-text"), (
        f"the owner's current read returned {owner_view['VersionId']!r}, "
        f"{owner_view['SecretString']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
