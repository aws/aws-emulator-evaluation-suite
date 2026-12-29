"""request-tag-condition-deny-refuses-create-key-with-other-team-tag-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-tag-condition-deny-refuses-create-key-with-other-team-tag-denied"
GROUP = "authorization"
SERVICES = ["iam", "payment-cryptography"]

# An HMAC algorithm cannot back a TDES card-verification key, so CreateKey never accepts this.
_UNUSABLE_ATTRIBUTES = {
    "KeyUsage": "TR31_C0_CARD_VERIFICATION_KEY",
    "KeyClass": "SYMMETRIC_KEY",
    "KeyAlgorithm": "HMAC_SHA256",
    "KeyModesOfUse": {"Generate": True, "Verify": True},
}
_CREATE_ACTION = "payment-cryptography:CreateKey"
_TEAM_KEY = "sim2real-team"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(ctx, pc, **request) -> tuple[str, str]:
    """(code, message) CreateKey answers with; an accepted key is scheduled for deletion, then fails."""
    try:
        made = pc.create_key(**request)["Key"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    arn = made["KeyArn"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: ctx.client("payment-cryptography").delete_key(KeyIdentifier=a,
                                                                    DeleteKeyInDays=3),
        "ResourceNotFoundException",
    ))
    raise AssertionError(f"CreateKey accepted attributes it must refuse; key state {made['KeyState']!r}")


def _session_client(ctx, sts, role_arn: str, session: str):
    """A payment-cryptography client signed as ``session`` of ``role_arn``, once the trust is usable."""
    pause = 1.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            break
        except ClientError as exc:
            # A just-created trust policy answers AccessDenied until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 10.0)
    return ctx.client("payment-cryptography", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _past_iam(ctx, pc, **request) -> tuple[str, str]:
    """CreateKey refusal once the role's own permission is effective; AccessDenied retried, bounded."""
    pause = 1.0
    for attempt in range(10):
        got = _refused(ctx, pc, **request)
        if got[0] != "AccessDeniedException" or attempt == 9:
            return got
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError("unreachable")


def _conditioned_role(ctx, iam, name: str, partition: str, team: str) -> str:
    """A role allowed to create and tag keys, with CreateKey denied unless the request tags ``team``."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": "*",
             "Action": [_CREATE_ACTION, "payment-cryptography:TagResource"]},
            {"Effect": "Deny", "Resource": "*", "Action": _CREATE_ACTION,
             "Condition": {"StringNotEquals": {f"aws:RequestTag/{_TEAM_KEY}": team}}},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="team-tag", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="team-tag"), "NoSuchEntity"))
    return arn


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Deny on CreateKey conditioned on aws:RequestTag refuses a CreateKey whose Tags carry another
    value with AccessDeniedException citing the explicit deny, while the request carrying the
    required value passes IAM and is judged on its key attributes.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/userguide/security_iam_service-with-iam.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    role = ctx.unique_name("sim2real-xsvc-pcteam-")
    team = ctx.unique_name("team-")
    role_arn = _conditioned_role(ctx, iam, role, partition, team)

    def request(value: str) -> dict:
        return {"KeyAttributes": _UNUSABLE_ATTRIBUTES, "Exportable": True,
                "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": _TEAM_KEY, "Value": value}]}

    session = "team-tag"
    pc = _session_client(ctx, sts, role_arn, session)

    judged = (
        "ValidationException",
        f"KeyAlgorithm {_UNUSABLE_ATTRIBUTES['KeyAlgorithm']} is not valid for the KeyUsage "
        f"{_UNUSABLE_ATTRIBUTES['KeyUsage']}.",
    )
    allowed = _past_iam(ctx, pc, **request(team))
    assert allowed == judged, (
        f"CreateKey tagged with the required team answered {allowed!r}, expected {judged!r}"
    )

    code, msg = _refused(ctx, pc, **request(f"{team}-other"))
    caller = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{session}"
    want = (
        f"User: {caller} is not authorized to perform: {_CREATE_ACTION} on resource: "
        f"arn:{partition}:payment-cryptography:{ctx.region}:{ctx.account}:key/* "
        f"with an explicit deny in an identity-based policy"
    )
    assert code == "AccessDeniedException", f"the other-team CreateKey was refused with {code!r}: {msg!r}"
    assert msg == want, f"refusal message was {msg!r}, expected {want!r}"

    again = _refused(ctx, pc, **request(team))
    assert again == judged, (
        f"after the denied request the required-team CreateKey answered {again!r}, expected {judged!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
