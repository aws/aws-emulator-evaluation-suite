"""iot-effective-policy-follows-default-version-not-latest."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "iot-effective-policy-follows-default-version-not-latest"
GROUP = "policy-versions"
SERVICES = ["iot"]

_VPCE = "vpce-00000000000000000"
_FOUR = ["iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive"]
_PINNED = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "AllowDataPlaneViaVPCE", "Effect": "Allow", "Action": _FOUR, "Resource": "*",
        "Condition": {"StringEquals": {"aws:SourceVpce": _VPCE}},
    }],
})
_OPEN = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Sid": "AllowAnywhere", "Effect": "Allow", "Action": _FOUR, "Resource": "*"}],
})


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A new policy version does not take effect until it is made the DEFAULT version:
    GetPolicy, GetEffectivePolicies and TestAuthorization follow the default, not the latest.
    """
    iot = ctx.client("iot")
    name = ctx.unique_name("sim2real-scn-iotpol-")
    iot.create_policy(policyName=name, policyDocument=_PINNED)
    ctx.on_cleanup(lambda: _delete_policy(ctx, name))

    cert = iot.create_keys_and_certificate(setAsActive=True)
    cert_arn, cert_id = cert["certificateArn"], cert["certificateId"]
    ctx.on_cleanup(lambda: _delete_cert(ctx, cert_id))
    iot.attach_policy(policyName=name, target=cert_arn)
    ctx.on_cleanup(lambda: iot.detach_policy(policyName=name, target=cert_arn))

    def effective() -> list[dict]:
        return iot.get_effective_policies(principal=cert_arn)["effectivePolicies"]

    eff = effective()
    assert len(eff) == 1, f"expected exactly one effective policy, got {[p for p in eff]!r}"
    assert json.loads(eff[0]["policyDocument"]) == json.loads(_PINNED), (
        f"the effective document is not the pinned one: {eff[0]['policyDocument']!r}"
    )

    # Version 2 is created but NOT made default.
    v2 = iot.create_policy_version(policyName=name, policyDocument=_OPEN, setAsDefault=False)
    assert v2["policyVersionId"] == "2", (
        f"the second version should be '2', got {v2['policyVersionId']!r}"
    )
    assert v2["isDefaultVersion"] is False, (
        "CreatePolicyVersion with setAsDefault=False reported isDefaultVersion=True"
    )
    versions = {v["versionId"]: v["isDefaultVersion"]
                for v in iot.list_policy_versions(policyName=name)["policyVersions"]}
    assert versions == {"1": True, "2": False}, (
        f"ListPolicyVersions reports {versions!r}, expected version 1 default and version 2 not"
    )

    # The invariant: the newer version changes nothing until it is promoted.
    assert json.loads(iot.get_policy(policyName=name)["policyDocument"]) == json.loads(_PINNED), (
        "GetPolicy returned the non-default version 2 document — it must return the DEFAULT version"
    )
    assert json.loads(effective()[0]["policyDocument"]) == json.loads(_PINNED), (
        "GetEffectivePolicies returned the non-default version 2 document"
    )
    decision = _decision(iot, cert_arn, ctx)
    assert decision == "IMPLICIT_DENY", (
        f"with the VPCE-pinned version 1 still default, TestAuthorization returned {decision!r}; "
        f"the unconditioned version 2 must not be in effect yet"
    )

    # The transition: promoting version 2 flips the document and the authorization decision.
    iot.set_default_policy_version(policyName=name, policyVersionId="2")
    assert json.loads(iot.get_policy(policyName=name)["policyDocument"]) == json.loads(_OPEN), (
        f"after SetDefaultPolicyVersion(2) GetPolicy still returns "
        f"{iot.get_policy(policyName=name)['policyDocument']!r}"
    )
    assert json.loads(effective()[0]["policyDocument"]) == json.loads(_OPEN), (
        f"after SetDefaultPolicyVersion(2) the effective document is "
        f"{effective()[0]['policyDocument']!r}"
    )
    decision = _decision(iot, cert_arn, ctx)
    assert decision == "ALLOWED", (
        f"after promoting the unconditioned version 2, TestAuthorization returned {decision!r} — "
        f"the authorizer is not resolving the new default version"
    )


def _decision(iot, cert_arn: str, ctx) -> str:
    acct = ctx.client("sts").get_caller_identity()["Account"]
    res = iot.test_authorization(
        principal=cert_arn,
        authInfos=[{"actionType": "PUBLISH",
                    "resources": [f"arn:aws:iot:{ctx.region}:{acct}:topic/sim2real/scn/t"]}],
    )["authResults"]
    assert len(res) == 1, f"TestAuthorization returned {len(res)} results for one authInfo: {res!r}"
    return res[0]["authDecision"]


def _delete_policy(ctx, name: str) -> None:
    """Delete every non-default version, then the policy. Raises on failure."""
    iot = ctx.client("iot")
    for v in iot.list_policy_versions(policyName=name).get("policyVersions") or []:
        if not v.get("isDefaultVersion"):
            iot.delete_policy_version(policyName=name, policyVersionId=v["versionId"])
    iot.delete_policy(policyName=name)


def _delete_cert(ctx, cert_id: str) -> None:
    """Deactivate then force-delete the certificate. Raises on failure."""
    iot = ctx.client("iot")
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id, forceDelete=True)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
