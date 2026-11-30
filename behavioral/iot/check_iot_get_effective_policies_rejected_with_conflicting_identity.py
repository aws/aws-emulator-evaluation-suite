"""iot-get-effective-policies-rejected-with-conflicting-identity."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "iot-get-effective-policies-rejected-with-conflicting-identity"
GROUP = "policy-attachment"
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
    """GetEffectivePolicies rejects a principal and a Cognito identity pool supplied together;
    principal alone still resolves the attached policy.
    """
    iot = ctx.client("iot")

    policy = ctx.unique_name("sim2real-scn-iotpol-")
    iot.create_policy(
        policyName=policy, policyDocument=_DOC, tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(lambda: _delete_policy(ctx, policy))

    cert = iot.create_keys_and_certificate(setAsActive=True)
    cert_arn, cert_id = cert["certificateArn"], cert["certificateId"]
    ctx.on_cleanup(lambda: _delete_cert(ctx, cert_id))
    iot.attach_policy(policyName=policy, target=cert_arn)
    ctx.on_cleanup(lambda: iot.detach_policy(policyName=policy, target=cert_arn))

    pool_id = f"{ctx.region}:00000000-0000-0000-0000-000000000000"

    # Break exactly one thing: supply a Cognito identity pool ALONGSIDE the principal.
    code, message = _error(
        lambda: iot.get_effective_policies(principal=cert_arn, cognitoIdentityPoolId=pool_id)
    )
    assert code == "InvalidRequestException", (
        f"GetEffectivePolicies with both principal={cert_arn!r} and "
        f"cognitoIdentityPoolId={pool_id!r} raised {code!r}, expected InvalidRequestException — "
        f"the two identities are mutually exclusive"
    )
    assert message == "Principal must be null if CognitoIdentityPoolId is provided.", (
        f"the refusal message was {message!r}, expected the exact text naming the conflict"
    )

    # The positive control: principal alone still resolves to the attached policy.
    eff = iot.get_effective_policies(principal=cert_arn)["effectivePolicies"]
    assert len(eff) == 1, (
        f"with only the principal supplied, exactly one effective policy is attached; "
        f"GetEffectivePolicies returned {[p.get('policyName') for p in eff]!r}"
    )
    assert eff[0]["policyName"] == policy, (
        f"the effective policy is {eff[0]['policyName']!r}, expected {policy!r}"
    )
    assert json.loads(eff[0]["policyDocument"]) == json.loads(_DOC), (
        f"the effective document is not the attached one: {eff[0]['policyDocument']!r}"
    )


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel: a falsy sentinel would let
    an over-permissive target read as a mismatched error code instead of an unexpected success.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _delete_policy(ctx, name: str) -> None:
    """Detach from every target, drop non-default versions, delete. A failed delete raises."""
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


def _delete_cert(ctx, cert_id: str) -> None:
    """Deactivate then force-delete the certificate. A failed delete raises."""
    from botocore.exceptions import ClientError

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
