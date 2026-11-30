"""iot-thing-group-policy-resolves-only-with-thingname."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "iot-thing-group-policy-resolves-only-with-thingname"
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A thing-group policy resolves only when GetEffectivePolicies is given thingName; the walk
    certificate -> thing -> thing group needs the thing, so principal-only returns nothing.
    """
    iot = ctx.client("iot")

    policy = ctx.unique_name("sim2real-scn-iotpol-")
    iot.create_policy(policyName=policy, policyDocument=_DOC)
    ctx.on_cleanup(lambda: _delete_policy(ctx, policy))

    group = ctx.unique_name("sim2real-scn-iotgrp-")
    group_arn = iot.create_thing_group(thingGroupName=group)["thingGroupArn"]
    ctx.on_cleanup(lambda: _delete_group(ctx, group))

    thing = ctx.unique_name("sim2real-scn-iotthing-")
    iot.create_thing(thingName=thing)
    ctx.on_cleanup(lambda: _delete_thing(ctx, thing))
    iot.add_thing_to_thing_group(thingGroupName=group, thingName=thing)
    ctx.on_cleanup(
        lambda: iot.remove_thing_from_thing_group(thingGroupName=group, thingName=thing)
    )

    cert = iot.create_keys_and_certificate(setAsActive=True)
    cert_arn, cert_id = cert["certificateArn"], cert["certificateId"]
    ctx.on_cleanup(lambda: _delete_cert(ctx, cert_id))
    iot.attach_thing_principal(thingName=thing, principal=cert_arn)
    ctx.on_cleanup(lambda: iot.detach_thing_principal(thingName=thing, principal=cert_arn))

    # The policy goes on the GROUP, not on the certificate.
    iot.attach_policy(policyName=policy, target=group_arn)
    ctx.on_cleanup(lambda: iot.detach_policy(policyName=policy, target=group_arn))
    on_group = [p["policyName"] for p in iot.list_attached_policies(target=group_arn)["policies"]]
    assert on_group == [policy], (
        f"ListAttachedPolicies for the thing group returned {on_group!r}, expected [{policy!r}]"
    )
    on_cert = [p["policyName"] for p in iot.list_attached_policies(target=cert_arn)["policies"]]
    assert on_cert == [], (
        f"the certificate carries no policy of its own, yet ListAttachedPolicies returned "
        f"{on_cert!r} — the group attachment must not be reported as a certificate attachment"
    )

    # The claim: the principal-only call cannot see it, the thingName-qualified call can.
    principal_only = iot.get_effective_policies(principal=cert_arn)["effectivePolicies"]
    assert principal_only == [], (
        f"GetEffectivePolicies(principal=...) returned {principal_only!r}; a thing-group policy is "
        f"not reachable from the certificate alone, because the walk needs the thing to find the "
        f"group"
    )
    qualified = iot.get_effective_policies(
        principal=cert_arn, thingName=thing
    )["effectivePolicies"]
    assert len(qualified) == 1, (
        f"GetEffectivePolicies(principal=..., thingName=...) returned "
        f"{[p.get('policyName') for p in qualified]!r}, expected exactly one policy"
    )
    assert qualified[0]["policyName"] == policy, (
        f"the resolved policy is {qualified[0]['policyName']!r}, expected {policy!r}"
    )
    assert json.loads(qualified[0]["policyDocument"]) == json.loads(_DOC), (
        f"the resolved document is {qualified[0]['policyDocument']!r}"
    )

    # The thing -> principals -> attached-policies walk returns nothing for a group attachment.
    via_upstream_path: list[str] = []
    for arn in iot.list_thing_principals(thingName=thing)["principals"]:
        via_upstream_path += [
            p["policyName"] for p in iot.list_attached_policies(target=arn)["policies"]
        ]
    assert via_upstream_path == [], (
        f"the certificate-only walk found {via_upstream_path!r}; on real AWS a thing-group "
        f"attachment is invisible to it, which is why the thingName-qualified call is the only "
        f"complete resolution"
    )


def _delete_policy(ctx, name: str) -> None:
    """Detach from every target, drop non-default versions, delete. Raises on failure."""
    iot = ctx.client("iot")
    for target in iot.list_targets_for_policy(policyName=name).get("targets") or []:
        iot.detach_policy(policyName=name, target=target)
    for v in iot.list_policy_versions(policyName=name).get("policyVersions") or []:
        if not v.get("isDefaultVersion"):
            iot.delete_policy_version(policyName=name, policyVersionId=v["versionId"])
    iot.delete_policy(policyName=name)


def _delete_group(ctx, group: str) -> None:
    """Delete the thing group. Raises on failure."""
    ctx.client("iot").delete_thing_group(thingGroupName=group)


def _delete_thing(ctx, thing: str) -> None:
    """Detach every principal, then delete the thing. Raises on failure."""
    iot = ctx.client("iot")
    for arn in iot.list_thing_principals(thingName=thing).get("principals") or []:
        iot.detach_thing_principal(thingName=thing, principal=arn)
    iot.delete_thing(thingName=thing)


def _delete_cert(ctx, cert_id: str) -> None:
    """Deactivate then force-delete the certificate. Raises on failure."""
    iot = ctx.client("iot")
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id, forceDelete=True)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
