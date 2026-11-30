"""iot-attached-policy-delete-blocked-until-detached-rejected."""

from __future__ import annotations

import json

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "iot-attached-policy-delete-blocked-until-detached-rejected"
GROUP = "policy-lifecycle"
SERVICES = ["iot"]

_DOC = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "DataPlane", "Effect": "Allow",
        "Action": ["iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive"],
        "Resource": "*",
        "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-00000000000000000"}},
    }],
})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeletePolicy stays refused with DeleteConflictException as long as any one of two
    attached certificates remains attached, and only the detach of the last one allows it.
    """
    iot = ctx.client("iot")
    policy = ctx.unique_name("sim2real-scn-iotpol-")
    iot.create_policy(policyName=policy, policyDocument=_DOC, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _delete_policy(iot, policy))

    cert_a = iot.create_keys_and_certificate(setAsActive=True)
    arn_a, id_a = cert_a["certificateArn"], cert_a["certificateId"]
    ctx.on_cleanup(lambda: _delete_cert(iot, id_a))
    cert_b = iot.create_keys_and_certificate(setAsActive=True)
    arn_b, id_b = cert_b["certificateArn"], cert_b["certificateId"]
    ctx.on_cleanup(lambda: _delete_cert(iot, id_b))

    iot.attach_policy(policyName=policy, target=arn_a)
    iot.attach_policy(policyName=policy, target=arn_b)
    targets = set(iot.list_targets_for_policy(policyName=policy)["targets"])
    assert targets == {arn_a, arn_b}, (
        f"expected both certificates attached, ListTargetsForPolicy returns {targets!r}"
    )

    expected_conflict = (
        "The policy cannot be deleted as the policy is attached to one or more principals "
        f"(name={policy})"
    )
    code, message = _error(lambda: iot.delete_policy(policyName=policy))
    assert code == "DeleteConflictException", (
        f"deleting {policy!r} with two certificates attached raised {code!r}, expected "
        f"DeleteConflictException"
    )
    assert message == expected_conflict, f"expected message {expected_conflict!r}, got {message!r}"

    # Detaching only one of the two targets must not be enough: the policy is still attached
    # to the other, so the identical delete is refused the same way.
    iot.detach_policy(policyName=policy, target=arn_a)
    targets = iot.list_targets_for_policy(policyName=policy)["targets"]
    assert targets == [arn_b], (
        f"after detaching one of two certificates, ListTargetsForPolicy returns {targets!r}"
    )

    code, message = _error(lambda: iot.delete_policy(policyName=policy))
    assert code == "DeleteConflictException", (
        f"deleting {policy!r} with one certificate still attached raised {code!r}, expected "
        f"DeleteConflictException"
    )
    assert message == expected_conflict, f"expected message {expected_conflict!r}, got {message!r}"
    got = iot.get_policy(policyName=policy)
    assert json.loads(got["policyDocument"]) == json.loads(_DOC), (
        f"the refused delete altered the document: {got['policyDocument']!r}"
    )

    # Detaching the last target is what actually unblocks it.
    iot.detach_policy(policyName=policy, target=arn_b)
    iot.delete_policy(policyName=policy)
    code, message = _error(lambda: iot.get_policy(policyName=policy))
    assert code == "ResourceNotFoundException", (
        f"after detaching both and deleting, GetPolicy raised {code!r}, expected "
        f"ResourceNotFoundException"
    )
    expected_gone = "Policy default version not found"
    assert message == expected_gone, f"expected message {expected_gone!r}, got {message!r}"


def _error(fn) -> tuple[str, str]:
    """The (code, message) of the ClientError fn() raises; raises if the call unexpectedly succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a ClientError, but the call succeeded and returned {result!r}")


def _delete_policy(iot, name: str) -> None:
    """Detach every target, drop non-default versions, then delete. Re-raises anything but not-found."""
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


def _delete_cert(iot, cert_id: str) -> None:
    """Deactivate then force-delete the certificate. Re-raises anything but not-found."""
    try:
        iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
        iot.delete_certificate(certificateId=cert_id, forceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
