"""iot-deny-stringnotequals-sourcevpce-denies-implicitly-rejected."""

from __future__ import annotations

import json

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "iot-deny-stringnotequals-sourcevpce-denies-implicitly-rejected"
GROUP = "policy-authorization"
SERVICES = ["iot"]

_VPCE = "vpce-00000000000000000"
_FOUR = ["iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive"]
# An unconditional Allow paired with a Deny whose condition is StringNotEquals on the same key.
_ALLOW_PLUS_DENY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [
        {"Sid": "AllowDataPlane", "Effect": "Allow", "Action": _FOUR, "Resource": "*"},
        {"Sid": "DenyOutsideVpce", "Effect": "Deny", "Action": _FOUR, "Resource": "*",
         "Condition": {"StringNotEquals": {"aws:SourceVpce": _VPCE}}},
    ],
})
_ALLOW_ONLY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [
        {"Sid": "AllowDataPlane", "Effect": "Allow", "Action": _FOUR, "Resource": "*"},
    ],
})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Allow + Deny/StringNotEquals on an absent SourceVpce evaluates as an implicit deny: the
    authorizer reports aws:SourceVpce missing rather than matching the negated operator, so the
    Deny never fires explicitly.
    """
    iot = ctx.client("iot")
    acct = ctx.client("sts").get_caller_identity()["Account"]
    infos = [{"actionType": "PUBLISH",
              "resources": [f"arn:aws:iot:{ctx.region}:{acct}:topic/sim2real/scn/t"]}]

    pinned = _attach(ctx, iot, _ALLOW_PLUS_DENY)
    control = _attach(ctx, iot, _ALLOW_ONLY)

    result = iot.test_authorization(principal=pinned["arn"], authInfos=infos)["authResults"][0]
    assert result["authDecision"] == "IMPLICIT_DENY", (
        f"Allow + Deny/StringNotEquals with no aws:SourceVpce in context was decided "
        f"{result['authDecision']!r}, expected IMPLICIT_DENY: {result!r}"
    )
    assert result["denied"]["explicitDeny"]["policies"] == [], (
        f"the Deny statement was reported as an EXPLICIT deny "
        f"{result['denied']['explicitDeny']!r} — real AWS does not fire a StringNotEquals Deny on "
        f"an absent key, it reports the key as missing instead"
    )
    attributed = [p["policyName"] for p in result["denied"]["implicitDeny"]["policies"]]
    assert attributed == [pinned["policy"]], (
        f"the refusal was attributed to {attributed!r}, expected [{pinned['policy']!r}]"
    )
    assert result["missingContextValues"] == ["aws:SourceVpce"], (
        f"missingContextValues is {result['missingContextValues']!r}, expected exactly "
        f"['aws:SourceVpce']"
    )
    assert result["allowed"]["policies"] == [], (
        f"the document's unconditional Allow must not survive the unsatisfiable Deny condition, "
        f"but allowed policies are {result['allowed']['policies']!r}"
    )

    # The positive control: exactly the same document with the Deny statement removed. This is the
    # ONE thing broken, and with it removed the unconditional Allow does permit the action, so the
    # refusal above is caused by the conditioned Deny and not by a defective Allow.
    ok = iot.test_authorization(principal=control["arn"], authInfos=infos)["authResults"][0]
    assert ok["authDecision"] == "ALLOWED", (
        f"the control document is the same Allow with the conditioned Deny removed, so PUBLISH "
        f"must be ALLOWED; the authorizer returned {ok['authDecision']!r}: {ok!r}"
    )
    names = [p["policyName"] for p in ok["allowed"]["policies"]]
    assert names == [control["policy"]], (
        f"the control's allow was attributed to {names!r}, expected [{control['policy']!r}]"
    )


def _attach(ctx, iot, document: str) -> dict:
    """Create a policy + an ACTIVE certificate and attach them. Cleanups registered as we go."""
    policy = ctx.unique_name("sim2real-scn-iotpol-")
    iot.create_policy(policyName=policy, policyDocument=document)
    ctx.on_cleanup(lambda: _delete_policy(ctx, policy))
    cert = iot.create_keys_and_certificate(setAsActive=True)
    ctx.on_cleanup(lambda cid=cert["certificateId"]: _delete_cert(ctx, cid))
    iot.attach_policy(policyName=policy, target=cert["certificateArn"])
    ctx.on_cleanup(
        lambda a=cert["certificateArn"]: iot.detach_policy(policyName=policy, target=a)
    )
    return {"policy": policy, "arn": cert["certificateArn"], "id": cert["certificateId"]}


def _delete_policy(ctx, name: str) -> None:
    """Detach from every target, drop non-default versions, delete; a failed delete raises."""
    iot = ctx.client("iot")
    try:
        for target in iot.list_targets_for_policy(policyName=name).get("targets") or []:
            iot.detach_policy(policyName=name, target=target)
        for v in iot.list_policy_versions(policyName=name).get("policyVersions") or []:
            if not v.get("isDefaultVersion"):
                iot.delete_policy_version(policyName=name, policyVersionId=v["versionId"])
        iot.delete_policy(policyName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_cert(ctx, cert_id: str) -> None:
    """Deactivate then force-delete the certificate; a failed delete raises."""
    iot = ctx.client("iot")
    try:
        iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
        iot.delete_certificate(certificateId=cert_id, forceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
