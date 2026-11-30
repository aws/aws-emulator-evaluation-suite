"""iot-duplicate-policy-name-rejected-without-overwriting-document."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "iot-duplicate-policy-name-rejected-without-overwriting-document"
GROUP = "policy-lifecycle"
SERVICES = ["iot"]

_FOUR = ["iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive"]
_PINNED = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "DataPlane", "Effect": "Allow", "Action": _FOUR, "Resource": "*",
        "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-00000000000000000"}},
    }],
})
_OPEN = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Sid": "DataPlane", "Effect": "Allow", "Action": _FOUR, "Resource": "*"}],
})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePolicy on an existing name is refused, without widening the stored document or
    adding a version, and the rejection is about the name and not the document.
    """
    iot = ctx.client("iot")
    resource_tags = [{"Key": "sim2real", "Value": CHECK}]
    name = ctx.unique_name("sim2real-scn-iotpol-")
    iot.create_policy(policyName=name, policyDocument=_PINNED, tags=resource_tags)
    ctx.on_cleanup(lambda: _delete_policy(ctx, name))

    # Break exactly one thing: re-use the name, and send a WIDER document with it.
    code, message = _error(lambda: iot.create_policy(policyName=name, policyDocument=_OPEN))
    assert code == "ResourceAlreadyExistsException", (
        f"CreatePolicy on the existing name {name!r} raised {code!r}, expected "
        f"ResourceAlreadyExistsException"
    )
    expected_message = f"Policy cannot be created - name already exists (name={name})"
    assert message == expected_message, (
        f"expected message {expected_message!r}, got {message!r}"
    )

    # The effect is absent: the stored document is still the restrictive one.
    got = iot.get_policy(policyName=name)
    assert json.loads(got["policyDocument"]) == json.loads(_PINNED), (
        f"the refused CreatePolicy replaced the stored document with the wider one: "
        f"{got['policyDocument']!r}"
    )
    assert got["defaultVersionId"] == "1", (
        f"the refused call changed the default version to {got['defaultVersionId']!r}"
    )
    versions = [v["versionId"] for v in iot.list_policy_versions(policyName=name)["policyVersions"]]
    assert versions == ["1"], (
        f"the refused CreatePolicy created a version: ListPolicyVersions returns {versions!r}"
    )

    # The positive control: the same wider document under a fresh name is accepted, so the rejection
    # above is about the NAME and not about the document.
    other = ctx.unique_name("sim2real-scn-iotpol-")
    iot.create_policy(policyName=other, policyDocument=_OPEN, tags=resource_tags)
    ctx.on_cleanup(lambda: _delete_policy(ctx, other))
    assert json.loads(iot.get_policy(policyName=other)["policyDocument"]) == json.loads(_OPEN), (
        f"the control policy {other!r} did not store the document it was given"
    )


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises if the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _delete_policy(ctx, name: str) -> None:
    """Detach from every target, drop non-default versions, delete. A failed delete raises;
    only the resource's own not-found code is swallowed."""
    from botocore.exceptions import ClientError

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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
