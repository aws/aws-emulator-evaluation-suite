"""iot-thing-principal-policy-attachment-graph-resolves-both-directions."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "iot-thing-principal-policy-attachment-graph-resolves-both-directions"
GROUP = "policy-attachment"
SERVICES = ["iot"]

_VPCE = "vpce-00000000000000000"
_DOC = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "AllowDataPlaneViaVPCE", "Effect": "Allow",
        "Action": ["iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive"],
        "Resource": "*", "Condition": {"StringEquals": {"aws:SourceVpce": _VPCE}},
    }],
})


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """thing -> principal -> policy resolves forwards and backwards, and only for the attached pair.

    ListThingPrincipals, ListPrincipalThings, ListAttachedPolicies and ListTargetsForPolicy must
    agree with each other, and a second thing and policy in the same account must appear in none.
    """
    iot = ctx.client("iot")

    policy = ctx.unique_name("sim2real-scn-iotpol-")
    iot.create_policy(policyName=policy, policyDocument=_DOC)
    ctx.on_cleanup(lambda: _delete_policy(ctx, policy))

    decoy_policy = ctx.unique_name("sim2real-scn-iotdecoy-")
    iot.create_policy(policyName=decoy_policy, policyDocument=_DOC)
    ctx.on_cleanup(lambda: _delete_policy(ctx, decoy_policy))

    thing = ctx.unique_name("sim2real-scn-iotthing-")
    iot.create_thing(thingName=thing)
    ctx.on_cleanup(lambda: _delete_thing(ctx, thing))

    decoy_thing = ctx.unique_name("sim2real-scn-iotdecoy-")
    iot.create_thing(thingName=decoy_thing)
    ctx.on_cleanup(lambda: _delete_thing(ctx, decoy_thing))

    cert = iot.create_keys_and_certificate(setAsActive=True)
    cert_arn, cert_id = cert["certificateArn"], cert["certificateId"]
    ctx.on_cleanup(lambda: _delete_cert(ctx, cert_id))

    iot.attach_policy(policyName=policy, target=cert_arn)
    ctx.on_cleanup(lambda: iot.detach_policy(policyName=policy, target=cert_arn))
    iot.attach_thing_principal(thingName=thing, principal=cert_arn)
    ctx.on_cleanup(lambda: iot.detach_thing_principal(thingName=thing, principal=cert_arn))

    # thing -> principal. Assert cardinality, not just membership: an empty list would otherwise
    # satisfy an `in`-only check.
    principals = _paginate(iot, "list_thing_principals", "principals", thingName=thing)
    assert principals == [cert_arn], (
        f"ListThingPrincipals for {thing!r} returned {principals!r}, expected exactly "
        f"[{cert_arn!r}]"
    )

    # principal -> policy: the second hop in the walk.
    attached = sorted(
        p["policyName"]
        for p in _paginate(iot, "list_attached_policies", "policies", target=cert_arn)
    )
    assert attached == [policy], (
        f"ListAttachedPolicies for the thing's principal returned {attached!r}, expected exactly "
        f"[{policy!r}] — the VPCE-restricting policy must resolve from the thing"
    )

    # Backwards: policy -> target, and principal -> thing.
    targets = _paginate(iot, "list_targets_for_policy", "targets", policyName=policy)
    assert targets == [cert_arn], (
        f"ListTargetsForPolicy for {policy!r} returned {targets!r}, expected exactly [{cert_arn!r}]"
    )
    things = _paginate(iot, "list_principal_things", "things", principal=cert_arn)
    assert things == [thing], (
        f"ListPrincipalThings for the certificate returned {things!r}, expected exactly [{thing!r}]"
    )

    # Isolation: the decoys exist in the same account and are attached to nothing.
    decoy_principals = _paginate(iot, "list_thing_principals", "principals",
                                 thingName=decoy_thing)
    assert decoy_principals == [], (
        f"the decoy thing {decoy_thing!r} has no principal attached, yet ListThingPrincipals "
        f"returned {decoy_principals!r} — the graph is not scoped to the thing"
    )
    decoy_targets = _paginate(iot, "list_targets_for_policy", "targets",
                              policyName=decoy_policy)
    assert decoy_targets == [], (
        f"the decoy policy {decoy_policy!r} is attached to nothing, yet ListTargetsForPolicy "
        f"returned {decoy_targets!r}"
    )

    # The edge is removable, and removing it removes exactly one view's content.
    iot.detach_thing_principal(thingName=thing, principal=cert_arn)
    after = _paginate(iot, "list_thing_principals", "principals", thingName=thing)
    assert after == [], (
        f"after DetachThingPrincipal the thing still reports principals {after!r}"
    )
    still = sorted(
        p["policyName"]
        for p in _paginate(iot, "list_attached_policies", "policies", target=cert_arn)
    )
    assert still == [policy], (
        f"detaching the principal from the THING must not detach the POLICY from the principal, "
        f"but ListAttachedPolicies now returns {still!r}"
    )
    iot.attach_thing_principal(thingName=thing, principal=cert_arn)


#: The IoT control plane uses TWO different continuation idioms and the request parameter differs
#: from the response field in one of them: `list_thing_principals` / `list_principal_things` take
#: `nextToken` and return `nextToken`, while `list_attached_policies` / `list_targets_for_policy`
#: take `marker` and return `nextMarker`. Sending `nextToken` to the latter is a
#: ParamValidationError, so the pair has to be declared per operation rather than guessed.
_PAGING = {
    "list_thing_principals": ("nextToken", "nextToken"),
    "list_principal_things": ("nextToken", "nextToken"),
    "list_attached_policies": ("marker", "nextMarker"),
    "list_targets_for_policy": ("marker", "nextMarker"),
}


def _paginate(iot, op: str, key: str, **kwargs) -> list:
    """Every page of a List* result: the account may hold more than fits on page one."""
    request_param, response_field = _PAGING[op]
    out: list = []
    token = None
    fn = getattr(iot, op)
    while True:
        call = dict(kwargs)
        if token:
            call[request_param] = token
        resp = fn(**call)
        out.extend(resp.get(key) or [])
        token = resp.get(response_field)
        if not token:
            return out


def _delete_policy(ctx, name: str) -> None:
    """Detach from every target, drop non-default versions, delete. Raises on failure."""
    iot = ctx.client("iot")
    for target in iot.list_targets_for_policy(policyName=name).get("targets") or []:
        iot.detach_policy(policyName=name, target=target)
    for v in iot.list_policy_versions(policyName=name).get("policyVersions") or []:
        if not v.get("isDefaultVersion"):
            iot.delete_policy_version(policyName=name, policyVersionId=v["versionId"])
    iot.delete_policy(policyName=name)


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
