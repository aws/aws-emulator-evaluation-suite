"""iot-policy-out-of-range-source-ip-cidr-rejected."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "iot-policy-out-of-range-source-ip-cidr-rejected"
GROUP = "policy-validation"
SERVICES = ["iot"]

_FOUR = ["iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive"]
_VALID_CIDR = "10.40.0.0/16"
#: A /33 exceeds IPv4's 32-bit length. It still matches "address/digits" syntactically, which is
#: why a store that only pattern-matches the condition value would accept it.
_OUT_OF_RANGE_CIDR = "10.40.0.0/33"


def _doc(cidr: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DataPlane", "Effect": "Allow", "Action": _FOUR, "Resource": "*",
            "Condition": {"IpAddress": {"aws:SourceIp": cidr}},
        }],
    })


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePolicy validates a Condition value's CIDR prefix length, not just its syntax.

    A /33 is refused by exact message and nothing is stored, while the /16 the same statement
    shape uses elsewhere is accepted and round-trips unchanged.
    """
    iot = ctx.client("iot")
    bad_name = ctx.unique_name("sim2real-scn-iotpol-")

    code, message = _error_code(lambda: iot.create_policy(policyName=bad_name,
                                                          policyDocument=_doc(_OUT_OF_RANGE_CIDR)))
    expected = (
        "MalformedPolicyException", "Policy document is Malformed: Invalid IP address in Conditions"
    )
    assert (code, message) == expected, (
        f"CreatePolicy with aws:SourceIp={_OUT_OF_RANGE_CIDR!r} raised {(code, message)!r}, "
        f"expected {expected!r}"
    )

    # The effect is absent: no policy was stored under that name.
    gone, gone_message = _error_code(lambda: iot.get_policy(policyName=bad_name))
    expected_gone = ("ResourceNotFoundException", "Policy default version not found")
    assert (gone, gone_message) == expected_gone, (
        f"the refused CreatePolicy left {bad_name!r} readable (GetPolicy raised "
        f"{(gone, gone_message)!r}, expected {expected_gone!r})"
    )

    # The positive control: the identical document with a CIDR that IS in range is accepted and the
    # value round-trips unchanged, so the rejection is about the prefix length alone.
    good_name = ctx.unique_name("sim2real-scn-iotpol-")
    iot.create_policy(policyName=good_name, policyDocument=_doc(_VALID_CIDR))
    ctx.on_cleanup(lambda: _delete_policy(ctx, good_name))
    stored = json.loads(iot.get_policy(policyName=good_name)["policyDocument"])
    assert stored["Statement"][0]["Condition"] == {"IpAddress": {"aws:SourceIp": _VALID_CIDR}}, (
        f"the control policy stored {stored['Statement'][0].get('Condition')!r}"
    )


def _error_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises if the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _delete_policy(ctx, name: str) -> None:
    """Detach every target, drop non-default versions, delete. A failed delete raises."""
    from botocore.exceptions import ClientError

    iot = ctx.client("iot")
    try:
        for target in iot.list_targets_for_policy(policyName=name).get("targets") or []:
            iot.detach_policy(policyName=name, target=target)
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
