"""iot-connect-client-id-scoping-denies-other-client-rejected."""

from __future__ import annotations

import json

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "iot-connect-client-id-scoping-denies-other-client-rejected"
GROUP = "policy-authorization"
SERVICES = ["iot"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TestAuthorization matches iot:Connect's client/<id> resource exactly: ALLOWED for the named
    client id, IMPLICIT_DENY for any other, with missingContextValues empty on that refusal — the
    signal that separates a resource mismatch from a condition-key refusal."""
    iot = ctx.client("iot")
    acct = ctx.client("sts").get_caller_identity()["Account"]
    allowed_id = ctx.unique_name("sim2real-scn-iotcli-")
    other_id = ctx.unique_name("sim2real-scn-iotcli-")

    policy = ctx.unique_name("sim2real-scn-iotpol-")
    iot.create_policy(policyName=policy, policyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "ConnectOneClient", "Effect": "Allow", "Action": ["iot:Connect"],
            "Resource": f"arn:aws:iot:{ctx.region}:{acct}:client/{allowed_id}",
        }],
    }))
    ctx.on_cleanup(lambda: _delete_policy(ctx, policy))

    cert = iot.create_keys_and_certificate(setAsActive=True)
    cert_arn, cert_id = cert["certificateArn"], cert["certificateId"]
    ctx.on_cleanup(lambda: _delete_cert(ctx, cert_id))
    iot.attach_policy(policyName=policy, target=cert_arn)
    ctx.on_cleanup(lambda: iot.detach_policy(policyName=policy, target=cert_arn))

    def connect(client_id: str) -> dict:
        results = iot.test_authorization(
            principal=cert_arn, clientId=client_id,
            authInfos=[{"actionType": "CONNECT",
                        "resources": [f"arn:aws:iot:{ctx.region}:{acct}:client/{client_id}"]}],
        )["authResults"]
        assert len(results) == 1, (
            f"TestAuthorization returned {len(results)} results for one authInfo: {results!r}"
        )
        return results[0]

    # The positive control comes first here: it is what proves the attachment resolves at all.
    ok = connect(allowed_id)
    assert ok["authDecision"] == "ALLOWED", (
        f"CONNECT as the client id the policy names was decided {ok['authDecision']!r}, expected "
        f"ALLOWED: {ok!r}"
    )
    names = [p["policyName"] for p in ok["allowed"]["policies"]]
    assert names == [policy], (
        f"the allow was attributed to {names!r}, expected [{policy!r}]"
    )
    assert ok["missingContextValues"] == [], (
        f"a policy with no Condition depends on no context key, yet the allowed result reports "
        f"missingContextValues={ok['missingContextValues']!r}"
    )

    # Break exactly one thing: the client id.
    denied = connect(other_id)
    assert denied["authDecision"] == "IMPLICIT_DENY", (
        f"CONNECT as {other_id!r}, which the policy does not name, was decided "
        f"{denied['authDecision']!r}, expected IMPLICIT_DENY: {denied!r}"
    )
    assert denied["allowed"]["policies"] == [], (
        f"the refused client id still reported allowed policies "
        f"{denied['allowed']['policies']!r}"
    )
    assert denied["denied"]["explicitDeny"]["policies"] == [], (
        f"a resource mismatch is an implicit deny, but explicitDeny is "
        f"{denied['denied']['explicitDeny']!r}"
    )
    assert denied["missingContextValues"] == [], (
        f"a RESOURCE mismatch must not be reported as a missing context value, but "
        f"missingContextValues is {denied['missingContextValues']!r} — that field is how a caller "
        f"tells a condition refusal apart from a resource refusal"
    )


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
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_cert(ctx, cert_id: str) -> None:
    """Deactivate then force-delete the certificate. A failed delete raises."""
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
