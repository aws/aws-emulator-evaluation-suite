"""iot-test-authorization-sourcevpce-missing-context-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iot-test-authorization-sourcevpce-missing-context-rejected"
GROUP = "policy-authorization"
SERVICES = ["iot"]

_VPCE = "vpce-00000000000000000"
_FOUR = ["iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive"]


def _doc(condition: dict | None) -> str:
    stmt: dict = {"Sid": "DataPlane", "Effect": "Allow", "Action": _FOUR, "Resource": "*"}
    if condition is not None:
        stmt["Condition"] = condition
    return json.dumps({"Version": "2012-10-17", "Statement": [stmt]})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A policy pinned to aws:SourceVpce denies CONNECT, PUBLISH, SUBSCRIBE and RECEIVE and names the
    missing context key; an otherwise identical policy without the condition allows the same batch
    for the same principal.
    """
    iot = ctx.client("iot")
    acct = ctx.client("sts").get_caller_identity()["Account"]
    client_id = ctx.unique_name("sim2real-scn-iotcli-")

    pinned = _attach(ctx, iot, _doc({"StringEquals": {"aws:SourceVpce": _VPCE}}))
    control = _attach(ctx, iot, _doc(None))

    infos = [
        {"actionType": "CONNECT", "resources": [f"arn:aws:iot:{ctx.region}:{acct}:client/{client_id}"]},
        {"actionType": "PUBLISH", "resources": [f"arn:aws:iot:{ctx.region}:{acct}:topic/sim2real/scn/t"]},
        {"actionType": "SUBSCRIBE",
         "resources": [f"arn:aws:iot:{ctx.region}:{acct}:topicfilter/sim2real/scn/t"]},
        {"actionType": "RECEIVE", "resources": [f"arn:aws:iot:{ctx.region}:{acct}:topic/sim2real/scn/t"]},
    ]

    # A batch of four authInfos against the pinned policy truncates at the first undecidable entry.
    batched = iot.test_authorization(principal=pinned["arn"], clientId=client_id,
                                     authInfos=infos)["authResults"]
    assert len(batched) == 1, (
        f"TestAuthorization returned {len(batched)} results for {len(infos)} authInfos against a "
        f"policy whose condition cannot be satisfied; real AWS truncates the batch at the first "
        f"undecidable entry and returns exactly 1: {batched!r}"
    )
    assert batched[0]["authInfo"]["actionType"] == infos[0]["actionType"], (
        f"the single result is for {batched[0]['authInfo']['actionType']!r}, expected the FIRST "
        f"authInfo's action {infos[0]['actionType']!r}"
    )

    # Each action is also asked alone, so the truncation above cannot hide a different answer for
    # the other three.
    for info in infos:
        action = info["actionType"]
        single = iot.test_authorization(principal=pinned["arn"], clientId=client_id,
                                       authInfos=[info])["authResults"]
        assert len(single) == 1, (
            f"a single-authInfo TestAuthorization for {action} returned {len(single)} results: "
            f"{single!r}"
        )
        result = single[0]
        assert result["authDecision"] == "IMPLICIT_DENY", (
            f"{action} against a policy pinned to {_VPCE!r} was decided "
            f"{result['authDecision']!r}, expected IMPLICIT_DENY: {result!r}"
        )
        assert result["missingContextValues"] == ["aws:SourceVpce"], (
            f"{action} was denied but the authorizer reported missingContextValues="
            f"{result['missingContextValues']!r}, expected exactly ['aws:SourceVpce'] — naming the "
            f"unsatisfiable condition key is what distinguishes a condition refusal from any other"
        )
        attributed = [p["policyName"] for p in result["denied"]["implicitDeny"]["policies"]]
        assert attributed == [pinned["policy"]], (
            f"{action}'s implicit deny was attributed to {attributed!r}, expected exactly "
            f"[{pinned['policy']!r}]"
        )
        assert result["denied"]["explicitDeny"]["policies"] == [], (
            f"{action} produced an EXPLICIT deny {result['denied']['explicitDeny']!r}; an "
            f"Allow whose condition is unsatisfied is an implicit deny, not an explicit one"
        )
        assert result["allowed"]["policies"] == [], (
            f"{action} was denied yet reported allowed policies "
            f"{result['allowed']['policies']!r}"
        )

    # The control: the same batch and principal shape with the Condition removed, so every entry is
    # decided and allowed.
    allowed = iot.test_authorization(principal=control["arn"], clientId=client_id,
                                     authInfos=infos)["authResults"]
    assert len(allowed) == len(infos), (
        f"the control returned {len(allowed)} results for {len(infos)} authInfos: {allowed!r} — "
        f"with no condition to block on, every entry in the batch must be decided"
    )
    for info, result in zip(infos, allowed):
        action = info["actionType"]
        assert result["authDecision"] == "ALLOWED", (
            f"the CONTROL policy has no Condition, so {action} must be ALLOWED; the authorizer "
            f"returned {result['authDecision']!r}: {result!r}"
        )
        assert result["missingContextValues"] == [], (
            f"the control reported missingContextValues={result['missingContextValues']!r} for "
            f"{action}; a policy with no Condition depends on no context key"
        )
        names = [p["policyName"] for p in result["allowed"]["policies"]]
        assert names == [control["policy"]], (
            f"the control's allow was attributed to {names!r}, expected [{control['policy']!r}]"
        )


def _attach(ctx, iot, document: str) -> dict:
    """Create a policy + an ACTIVE certificate and attach them. Cleanups registered as we go."""
    policy = ctx.unique_name("sim2real-scn-iotpol-")
    iot.create_policy(policyName=policy, policyDocument=document,
                      tags=[{"Key": "sim2real", "Value": CHECK}])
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
