"""iot-policy-statement-without-condition-keeps-condition-absent."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iot-policy-statement-without-condition-keeps-condition-absent"
GROUP = "policy-representation"
SERVICES = ["iot"]

_VPCE = "vpce-00000000000000000"
# Two statements, deliberately asymmetric: one CONDITIONED, one not. A security scanner that
# flags an unrestricted Allow by testing for the Condition key's presence can only tell the two
# statements apart if the absence of the key survives the round trip.
_DOC = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PinnedToVpce",
            "Effect": "Allow",
            "Action": ["iot:Publish"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceVpce": _VPCE}},
        },
        {
            "Sid": "NoConditionAtAll",
            "Effect": "Allow",
            "Action": ["iot:Subscribe"],
            "Resource": "*",
        },
    ],
}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A statement with no Condition stays ABSENT, not filled in as an empty map, when read back
    through GetEffectivePolicies for a certificate it is attached to, while its conditioned
    sibling statement's Condition survives the same path.
    """
    iot = ctx.client("iot")
    name = ctx.unique_name("sim2real-scn-iotpol-")
    iot.create_policy(
        policyName=name,
        policyDocument=json.dumps(_DOC),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_policy(iot, name))

    cert = iot.create_keys_and_certificate(setAsActive=True)
    cert_id = cert["certificateId"]
    cert_arn = cert["certificateArn"]
    ctx.on_cleanup(lambda: _delete_certificate(iot, cert_id))

    iot.attach_policy(policyName=name, target=cert_arn)

    effective = iot.get_effective_policies(principal=cert_arn)["effectivePolicies"]
    matches = [p for p in effective if p["policyName"] == name]
    # Cardinality first: a duplicate or a dropped entry would otherwise pass the loop below.
    assert len(matches) == 1, (
        f"expected exactly one effective policy named {name!r} for {cert_arn!r}, got "
        f"{[p['policyName'] for p in effective]!r}"
    )

    doc = json.loads(matches[0]["policyDocument"])
    statements = doc["Statement"]
    assert len(statements) == 2, (
        f"the policy declared 2 statements, GetEffectivePolicies returned {len(statements)}: "
        f"{[s.get('Sid') for s in statements]!r}"
    )
    by_sid = {s["Sid"]: s for s in statements}
    assert sorted(by_sid) == ["NoConditionAtAll", "PinnedToVpce"], (
        f"the statement Sids came back as {sorted(by_sid)!r}"
    )

    # The claim: the key is absent, not present-and-empty and not null.
    bare = by_sid["NoConditionAtAll"]
    assert "Condition" not in bare, (
        f"the unconditioned statement came back carrying a Condition key: {bare!r} — an absent "
        f"Condition means 'unrestricted' to every reader of this document, so materializing the "
        f"key changes the policy's meaning while looking correct"
    )
    assert sorted(bare) == ["Action", "Effect", "Resource", "Sid"], (
        f"the unconditioned statement's keys are {sorted(bare)!r}, expected exactly "
        f"['Action', 'Effect', 'Resource', 'Sid']"
    )

    # The positive control: the SIBLING statement's Condition did survive, so the absence above is
    # an omission being preserved rather than a store that drops Conditions altogether.
    pinned = by_sid["PinnedToVpce"]
    assert pinned["Condition"]["StringEquals"]["aws:SourceVpce"] == _VPCE, (
        f"the conditioned sibling statement lost its Condition: {pinned!r} — with this control "
        f"failing, the assertion above proves nothing"
    )


def _delete_policy(iot, name: str) -> None:
    """Detach every target, delete every non-default version, then the policy itself."""
    try:
        for t in iot.list_targets_for_policy(policyName=name).get("targets", []):
            iot.detach_policy(policyName=name, target=t)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    try:
        for v in iot.list_policy_versions(policyName=name).get("policyVersions") or []:
            if not v.get("isDefaultVersion"):
                iot.delete_policy_version(policyName=name, policyVersionId=v["versionId"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    try:
        iot.delete_policy(policyName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_certificate(iot, cert_id: str) -> None:
    """Deactivate, then force-delete a certificate; absence of the certificate is not a failure."""
    try:
        iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    try:
        iot.delete_certificate(certificateId=cert_id, forceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
