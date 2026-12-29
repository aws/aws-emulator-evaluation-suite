"""get-federation-token-session-tag-keys-differing-only-in-case-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-federation-token-session-tag-keys-differing-only-in-case-rejected"
GROUP = "session-tags"
SERVICES = ["sts"]

_LABEL = [{"Key": "sim2real", "Value": "federation-tag-key-case"}]
_CASE_CLASH = "Duplicate tag keys found. Please note that Tag keys are case insensitive."
# Fresh keys, and a user policy just written, answer these until they reach STS.
_SETTLING = ("InvalidClientTokenId", "AccessDenied")


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; anything but the resource's own not-found code raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _after_settling(call):
    """``call()``, retried with backoff (10 tries) while the user's key or grant settles."""
    pause = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _SETTLING or attempt == 9:
                raise
        # IAM exposes no readiness signal for a key or an inline policy.
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("the federating user never settled")


def _refused(call) -> tuple[str, str]:
    """(code, message) ``call()`` is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(
        f"GetFederationToken accepted the request and returned {sorted(answer)!r}"
    )


def _settled_refusal(call) -> tuple[str, str]:
    """``_refused(call)``, asked again with backoff (10 tries) while the refusal is settling."""
    pause = 1.0
    got = _refused(call)
    for _ in range(9):
        if got[0] not in _SETTLING:
            return got
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
        got = _refused(call)
    return got


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetFederationToken refuses session tags Department and department together, as tag keys are
    case insensitive, while distinct keys mint a federated session that resolves to its name.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_GetFederationToken.html
    """
    iam = ctx.client("iam")

    user = ctx.unique_name("sim2real-fedcase-")
    made = iam.create_user(UserName=user, Tags=_LABEL)["User"]
    ctx.on_cleanup(_teardown(lambda u=user: iam.delete_user(UserName=u), "NoSuchEntity"))
    user_arn = made["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:user/{re.escape(user)}", user_arn), (
        f"CreateUser returned an ARN of unexpected shape: {user_arn!r}"
    )
    partition = user_arn.split(":")[1]

    iam.put_user_policy(
        UserName=user,
        PolicyName="federate-with-tags",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["sts:GetFederationToken", "sts:TagSession"],
                "Resource": "*",
            }],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda u=user: iam.delete_user_policy(UserName=u, PolicyName="federate-with-tags"),
        "NoSuchEntity",
    ))

    key = iam.create_access_key(UserName=user)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda u=user, k=key_id: iam.delete_access_key(UserName=u, AccessKeyId=k), "NoSuchEntity"
    ))
    as_user = ctx.client("sts", creds={
        "aws_access_key_id": key_id,
        "aws_secret_access_key": key["SecretAccessKey"],
    })

    # Positive control: two keys that differ in more than case.
    fed = _after_settling(lambda: as_user.get_federation_token(
        Name="tagged-ok",
        Tags=[{"Key": "Department", "Value": "Marketing"}, {"Key": "Division", "Value": "Retail"}],
    ))
    fed_arn = fed["FederatedUser"]["Arn"]
    expected_fed = f"arn:{partition}:sts::{ctx.account}:federated-user/tagged-ok"
    assert fed_arn == expected_fed, f"the federated user ARN is {fed_arn!r}, not {expected_fed!r}"
    creds = fed["Credentials"]
    as_fed = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    who = _after_settling(as_fed.get_caller_identity)["Arn"]
    assert who == expected_fed, (
        f"the federated credentials resolve to {who!r}, not to the federated user minted"
    )

    # The one break: the second key repeats the first in other letter case.
    got = _settled_refusal(lambda: as_user.get_federation_token(
        Name="tagged-clash",
        Tags=[
            {"Key": "Department", "Value": "Marketing"},
            {"Key": "department", "Value": "Engineering"},
        ],
    ))
    assert got == ("InvalidParameterValue", _CASE_CLASH), (
        f"session tags Department and department together gave {got!r}"
    )

    # Either spelling on its own is the legal neighbour, accepted after the refusal.
    lone = _after_settling(lambda: as_user.get_federation_token(
        Name="tagged-lower",
        Tags=[{"Key": "department", "Value": "Engineering"}],
    ))
    lone_arn = lone["FederatedUser"]["Arn"]
    assert lone_arn == f"arn:{partition}:sts::{ctx.account}:federated-user/tagged-lower", (
        f"the single lower-case tag federated user has ARN suffix {lone_arn.rsplit(':', 1)[-1]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
