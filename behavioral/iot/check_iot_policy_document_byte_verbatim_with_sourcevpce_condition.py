"""iot-policy-document-byte-verbatim-with-sourcevpce-condition."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "iot-policy-document-byte-verbatim-with-sourcevpce-condition"
GROUP = "policy-representation"
SERVICES = ["iot"]


def _doc(vpce: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AllowDataPlaneViaVPCE",
                    "Effect": "Allow",
                    "Action": ["iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive"],
                    "Resource": "*",
                    "Condition": {"StringEquals": {"aws:SourceVpce": vpce}},
                }
            ],
        },
        separators=(",", ":"),
    )


_VPCE_1 = "vpce-00000000000000000"
_VPCE_2 = "vpce-01111111111111111"
_DOC_V1 = _doc(_VPCE_1)
_DOC_V2 = _doc(_VPCE_2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A non-default policy version's VPCE-conditioned document round-trips byte-verbatim through
    GetPolicyVersion, and promoting it to default leaves the superseded version's own bytes intact.
    """
    iot = ctx.client("iot")
    name = ctx.unique_name("sim2real-scn-iotpol-")

    created = iot.create_policy(policyName=name, policyDocument=_DOC_V1)
    ctx.on_cleanup(lambda: _delete_policy(ctx, name))

    assert created["policyDocument"] == _DOC_V1, (
        f"CreatePolicy echoed a document that is not the one sent.\n  sent: {_DOC_V1!r}\n"
        f"  got:  {created['policyDocument']!r}"
    )
    assert created["policyVersionId"] == "1", (
        f"the first version of {name!r} should be '1', CreatePolicy reported "
        f"{created['policyVersionId']!r}"
    )
    want_arn = f"arn:aws:iot:{ctx.region}:{ctx.account}:policy/{name}"
    assert created["policyArn"] == want_arn, (
        f"policyArn is {created['policyArn']!r}, expected {want_arn!r}"
    )

    v2 = iot.create_policy_version(policyName=name, policyDocument=_DOC_V2, setAsDefault=False)
    assert v2["policyDocument"] == _DOC_V2, (
        f"CreatePolicyVersion echoed a document that is not the one sent.\n  sent: {_DOC_V2!r}\n"
        f"  got:  {v2['policyDocument']!r}"
    )
    assert v2["policyVersionId"] == "2", (
        f"the second version of {name!r} should be '2', CreatePolicyVersion reported "
        f"{v2['policyVersionId']!r}"
    )
    assert v2["isDefaultVersion"] is False, (
        f"CreatePolicyVersion(setAsDefault=False) reported isDefaultVersion="
        f"{v2['isDefaultVersion']!r}"
    )

    got_v2 = iot.get_policy_version(policyName=name, policyVersionId="2")
    assert got_v2["policyDocument"] == _DOC_V2, (
        f"GetPolicyVersion('2') did not return the stored bytes.\n  sent: {_DOC_V2!r}\n"
        f"  got:  {got_v2['policyDocument']!r}"
    )
    assert got_v2["isDefaultVersion"] is False, (
        f"GetPolicyVersion('2') reports isDefaultVersion={got_v2['isDefaultVersion']!r} "
        "before it has been promoted"
    )

    got_default = iot.get_policy(policyName=name)
    assert got_default["policyDocument"] == _DOC_V1, (
        "creating a non-default version changed the document GetPolicy returns for the default.\n"
        f"  expected: {_DOC_V1!r}\n  got:      {got_default['policyDocument']!r}"
    )
    assert got_default["defaultVersionId"] == "1", (
        f"the default version should still be '1', GetPolicy reports "
        f"{got_default['defaultVersionId']!r}"
    )

    iot.set_default_policy_version(policyName=name, policyVersionId="2")

    promoted = iot.get_policy(policyName=name)
    assert promoted["policyDocument"] == _DOC_V2, (
        "promoting version 2 did not flip the document GetPolicy returns.\n"
        f"  expected: {_DOC_V2!r}\n  got:      {promoted['policyDocument']!r}"
    )
    assert promoted["defaultVersionId"] == "2", (
        f"after SetDefaultPolicyVersion('2') the default should be '2', GetPolicy reports "
        f"{promoted['defaultVersionId']!r}"
    )

    superseded = iot.get_policy_version(policyName=name, policyVersionId="1")
    assert superseded["policyDocument"] == _DOC_V1, (
        "the superseded version's own bytes changed after it was displaced as default.\n"
        f"  expected: {_DOC_V1!r}\n  got:      {superseded['policyDocument']!r}"
    )
    assert superseded["isDefaultVersion"] is False, (
        f"GetPolicyVersion('1') reports isDefaultVersion={superseded['isDefaultVersion']!r} "
        "after version 2 was promoted"
    )

    # The structural half: the now-default version's condition map survived the round trip.
    doc = json.loads(promoted["policyDocument"])
    stmt = doc["Statement"][0]
    assert stmt["Action"] == ["iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive"], (
        f"the Action list order was not preserved: {stmt['Action']!r}"
    )
    cond = stmt["Condition"]
    assert list(cond) == ["StringEquals"], (
        f"the Condition should hold exactly one operator 'StringEquals', got {list(cond)!r}"
    )
    assert list(cond["StringEquals"]) == ["aws:SourceVpce"], (
        f"the condition key case was not preserved: {list(cond['StringEquals'])!r} — "
        f"'aws:SourceVpce' is case-sensitive and IoT authorization keys off it exactly"
    )
    assert cond["StringEquals"]["aws:SourceVpce"] == _VPCE_2, (
        f"the pinned VPC endpoint id came back as {cond['StringEquals']['aws:SourceVpce']!r}"
    )


def _delete_policy(ctx, name: str) -> None:
    """Delete every non-default version, then the policy."""
    iot = ctx.client("iot")
    for v in iot.list_policy_versions(policyName=name).get("policyVersions") or []:
        if not v.get("isDefaultVersion"):
            iot.delete_policy_version(policyName=name, policyVersionId=v["versionId"])
    iot.delete_policy(policyName=name)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
