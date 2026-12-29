"""create-key-with-tags-lacking-tag-resource-permission-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-with-tags-lacking-tag-resource-permission-denied"
GROUP = "authorization"
SERVICES = ["iam", "payment-cryptography"]

# An HMAC algorithm cannot back a TDES card-verification key, so CreateKey never accepts this.
_UNUSABLE_ATTRIBUTES = {
    "KeyUsage": "TR31_C0_CARD_VERIFICATION_KEY",
    "KeyClass": "SYMMETRIC_KEY",
    "KeyAlgorithm": "HMAC_SHA256",
    "KeyModesOfUse": {"Generate": True, "Verify": True},
}
_TAG_ACTION = "payment-cryptography:TagResource"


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


def _make_role(ctx, iam, name: str, partition: str, actions: list[str]) -> str:
    """A role this account may assume, carrying one inline policy allowing ``actions`` on all keys."""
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
    grant = {"Version": "2012-10-17",
             "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="key-create", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="key-create"), "NoSuchEntity"))
    return arn


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateKey with Tags also needs payment-cryptography:TagResource: a role lacking it is refused
    AccessDeniedException naming TagResource, while the same request passes IAM without Tags or once
    the role holds TagResource, and is then judged on its key attributes.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/userguide/manage-tags-api.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    bare_role = ctx.unique_name("sim2real-xsvc-pctag-")
    tagging_role = ctx.unique_name("sim2real-xsvc-pctag-")
    bare_arn = _make_role(ctx, iam, bare_role, partition, ["payment-cryptography:CreateKey"])
    tagging_arn = _make_role(ctx, iam, tagging_role, partition,
                             ["payment-cryptography:CreateKey", _TAG_ACTION])

    marker = ctx.unique_name("sim2real-xsvc-pctag-")
    tagged = {"KeyAttributes": _UNUSABLE_ATTRIBUTES, "Exportable": True,
              "Tags": [{"Key": "sim2real", "Value": marker}]}
    untagged = {"KeyAttributes": _UNUSABLE_ATTRIBUTES, "Exportable": True}

    session = "create-key-tags"
    bare = _session_client(ctx, sts, bare_arn, session)
    tagging = _session_client(ctx, sts, tagging_arn, session)

    # The untagged request needs CreateKey alone, so it reaches the service's attribute validation.
    neighbour = _past_iam(ctx, bare, **untagged)
    judged = (
        "ValidationException",
        f"KeyAlgorithm {_UNUSABLE_ATTRIBUTES['KeyAlgorithm']} is not valid for the KeyUsage "
        f"{_UNUSABLE_ATTRIBUTES['KeyUsage']}.",
    )
    assert neighbour == judged, (
        f"the untagged CreateKey from the CreateKey-only role answered {neighbour!r}, "
        f"expected {judged!r}"
    )

    code, msg = _refused(ctx, bare, **tagged)
    caller = f"arn:{partition}:sts::{ctx.account}:assumed-role/{bare_role}/{session}"
    want = (
        f"User: {caller} is not authorized to perform: {_TAG_ACTION} on resource: "
        f"arn:{partition}:payment-cryptography:{ctx.region}:{ctx.account}:key/* "
        f"because no identity-based policy allows the {_TAG_ACTION} action"
    )
    assert code == "AccessDeniedException", f"the tagged CreateKey was refused with {code!r}: {msg!r}"
    assert msg == want, f"refusal message was {msg!r}, expected {want!r}"

    control = _past_iam(ctx, tagging, **tagged)
    assert control == judged, (
        f"with TagResource granted the tagged CreateKey answered {control!r}, "
        f"expected the attribute refusal {judged!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
