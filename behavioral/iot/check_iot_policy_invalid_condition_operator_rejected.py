"""iot-policy-invalid-condition-operator-rejected."""

from __future__ import annotations

import json

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "iot-policy-invalid-condition-operator-rejected"
GROUP = "policy-validation"
SERVICES = ["iot"]

_VPCE = "vpce-00000000000000000"
_FOUR = ["iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive"]


def _doc(operator: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DataPlane", "Effect": "Allow", "Action": _FOUR, "Resource": "*",
            "Condition": {operator: {"aws:SourceVpce": _VPCE}},
        }],
    })


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """IoT validates the Condition OPERATOR at CreatePolicy time: an unknown operator is refused as
    MalformedPolicyException, while the same key and value under a valid operator is accepted and
    round-trips unchanged.
    """
    iot = ctx.client("iot")
    bad_name = ctx.unique_name("sim2real-scn-iotpol-")

    code, message = _error(lambda: iot.create_policy(policyName=bad_name,
                                                      policyDocument=_doc("StringEqualsNope")))
    assert code == "MalformedPolicyException", (
        f"CreatePolicy with the condition operator 'StringEqualsNope' raised {code!r}, expected "
        f"MalformedPolicyException"
    )
    expected_message = "Policy document is Malformed: Invalid Condition type : StringEqualsNope"
    assert message == expected_message, (
        f"CreatePolicy with the condition operator 'StringEqualsNope' raised message {message!r}, "
        f"expected {expected_message!r}"
    )

    # The effect is absent: the refused create did not leave a policy behind.
    gone, gone_message = _error(lambda: iot.get_policy(policyName=bad_name))
    assert gone == "ResourceNotFoundException", (
        f"the refused CreatePolicy left {bad_name!r} readable (GetPolicy raised {gone!r})"
    )
    expected_gone_message = "Policy default version not found"
    assert gone_message == expected_gone_message, (
        f"GetPolicy on the never-created {bad_name!r} raised message {gone_message!r}, expected "
        f"{expected_gone_message!r}"
    )

    # The positive control: the identical document with the one valid operator is accepted and
    # round-trips, so the rejection is about the operator and not about the key, value or actions.
    good_name = ctx.unique_name("sim2real-scn-iotpol-")
    iot.create_policy(policyName=good_name, policyDocument=_doc("StringEquals"),
                       tags=[{"Key": "sim2real-check", "Value": CHECK}])
    ctx.on_cleanup(lambda: _delete_policy(iot, good_name))
    stored = json.loads(iot.get_policy(policyName=good_name)["policyDocument"])
    assert stored["Statement"][0]["Condition"] == {"StringEquals": {"aws:SourceVpce": _VPCE}}, (
        f"the control policy stored {stored['Statement'][0].get('Condition')!r}"
    )


def _error(fn):
    """Call fn(); return the (code, message) of the ClientError it raises. A success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a ClientError, but the call SUCCEEDED and returned {result!r}")


def _delete_policy(iot, name: str) -> None:
    """Detach from every target, drop non-default versions, delete. A failed delete raises."""
    for target in iot.list_targets_for_policy(policyName=name).get("targets") or []:
        iot.detach_policy(policyName=name, target=target)
    for v in iot.list_policy_versions(policyName=name).get("policyVersions") or []:
        if not v.get("isDefaultVersion"):
            iot.delete_policy_version(policyName=name, policyVersionId=v["versionId"])
    iot.delete_policy(policyName=name)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
