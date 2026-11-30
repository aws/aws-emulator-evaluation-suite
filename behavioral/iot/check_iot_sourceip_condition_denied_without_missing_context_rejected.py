"""iot-sourceip-condition-denied-without-missing-context-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iot-sourceip-condition-denied-without-missing-context-rejected"
GROUP = "policy-authorization"
SERVICES = ["iot"]

_VPCE = "vpce-00000000000000000"
_CIDR = "10.40.0.0/16"
_FOUR = ["iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive"]


def _doc(condition: dict) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Sid": "DataPlane", "Effect": "Allow", "Action": _FOUR,
                       "Resource": "*", "Condition": condition}],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An unsatisfied IpAddress condition denies without naming a missing context key; SourceVpce does.

    Both reach IMPLICIT_DENY and attribute to their own policy, but `aws:SourceVpce` is absent from
    the request context and lands in `missingContextValues` while `aws:SourceIp` is present-but-non-matching and is reported as nothing at all.
    """
    iot = ctx.client("iot")
    acct = ctx.client("sts").get_caller_identity()["Account"]
    infos = [{"actionType": "PUBLISH",
              "resources": [f"arn:aws:iot:{ctx.region}:{acct}:topic/sim2real/scn/t"]}]

    vpce = _attach(ctx, iot, _doc({"StringEquals": {"aws:SourceVpce": _VPCE}}))
    sourceip = _attach(ctx, iot, _doc({"IpAddress": {"aws:SourceIp": _CIDR}}))

    a = iot.test_authorization(principal=vpce["arn"], authInfos=infos)["authResults"][0]
    b = iot.test_authorization(principal=sourceip["arn"], authInfos=infos)["authResults"][0]

    # Both refuse, and both attribute the refusal to their own policy: the two runs differ in ONE
    # thing only, which is what makes the missingContextValues comparison below meaningful.
    for label, result, policy in (("SourceVpce", a, vpce["policy"]),
                                  ("SourceIp", b, sourceip["policy"])):
        assert result["authDecision"] == "IMPLICIT_DENY", (
            f"the {label}-conditioned policy decided {result['authDecision']!r}, expected "
            f"IMPLICIT_DENY: {result!r}"
        )
        attributed = [p["policyName"] for p in result["denied"]["implicitDeny"]["policies"]]
        assert attributed == [policy], (
            f"the {label} refusal was attributed to {attributed!r}, expected [{policy!r}]"
        )

    assert a["missingContextValues"] == ["aws:SourceVpce"], (
        f"the VPCE-conditioned refusal reported missingContextValues="
        f"{a['missingContextValues']!r}, expected exactly ['aws:SourceVpce']"
    )
    assert b["missingContextValues"] == [], (
        f"the IpAddress-conditioned refusal reported missingContextValues="
        f"{b['missingContextValues']!r}, expected an empty list — aws:SourceIp is a key the IoT "
        f"authorizer always has, so an unsatisfied IpAddress condition is a non-match rather than a "
        f"missing context value, and only the VPCE key is reported as missing"
    )

    # The IpAddress document is not itself defective: it round-trips exactly as written, so the
    # empty missingContextValues above is a property of the KEY, not of a rejected document.
    stored = json.loads(iot.get_policy(policyName=sourceip["policy"])["policyDocument"])
    assert stored["Statement"][0]["Condition"] == {"IpAddress": {"aws:SourceIp": _CIDR}}, (
        f"the IpAddress condition did not round-trip: "
        f"{stored['Statement'][0].get('Condition')!r}"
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
    """Detach from every target, drop non-default versions, delete. A failed delete raises."""
    iot = ctx.client("iot")
    try:
        for target in iot.list_targets_for_policy(policyName=name).get("targets") or []:
            iot.detach_policy(policyName=name, target=target)
        for v in iot.list_policy_versions(policyName=name).get("policyVersions") or []:
            if not v.get("isDefaultVersion"):
                iot.delete_policy_version(policyName=name, policyVersionId=v["versionId"])
        iot.delete_policy(policyName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise


def _delete_cert(ctx, cert_id: str) -> None:
    """Deactivate then force-delete the certificate. A failed delete raises."""
    iot = ctx.client("iot")
    try:
        iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
        iot.delete_certificate(certificateId=cert_id, forceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
