"""iot-attachment-construction-idempotent-except-thing-attributes-rejected."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "iot-attachment-construction-idempotent-except-thing-attributes-rejected"
GROUP = "environment-fidelity"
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
    """Repeated AttachPolicy/AttachThingPrincipal leave one edge and a bare repeated CreateThing
    keeps version 1, but CreateThing with an attributePayload is ResourceAlreadyExistsException.
    """
    iot = ctx.client("iot")

    policy = ctx.unique_name("sim2real-scn-iotpol-")
    iot.create_policy(policyName=policy, policyDocument=_DOC)
    ctx.on_cleanup(lambda: _delete_policy(ctx, policy))

    thing = ctx.unique_name("sim2real-scn-iotthing-")
    created = iot.create_thing(thingName=thing)
    ctx.on_cleanup(lambda: _delete_thing(ctx, thing))
    assert created["thingName"] == thing, (
        f"CreateThing returned thingName {created['thingName']!r}, expected {thing!r}"
    )

    cert = iot.create_keys_and_certificate(setAsActive=True)
    cert_arn, cert_id = cert["certificateArn"], cert["certificateId"]
    ctx.on_cleanup(lambda: _delete_cert(ctx, cert_id))

    # Run the whole build twice, back to back.
    for _ in range(2):
        iot.create_thing(thingName=thing)
        iot.attach_policy(policyName=policy, target=cert_arn)
        iot.attach_thing_principal(thingName=thing, principal=cert_arn)
    ctx.on_cleanup(lambda: iot.detach_thing_principal(thingName=thing, principal=cert_arn))
    ctx.on_cleanup(lambda: iot.detach_policy(policyName=policy, target=cert_arn))

    principals = iot.list_thing_principals(thingName=thing)["principals"]
    assert principals == [cert_arn], (
        f"after attaching the principal twice the thing reports {principals!r}; the edge is a set, "
        f"not a list, so the second attach must not duplicate it"
    )
    attached = [p["policyName"] for p in iot.list_attached_policies(target=cert_arn)["policies"]]
    assert attached == [policy], (
        f"after attaching the policy twice the certificate reports {attached!r}"
    )
    targets = iot.list_targets_for_policy(policyName=policy)["targets"]
    assert targets == [cert_arn], (
        f"after attaching twice ListTargetsForPolicy reports {targets!r}"
    )
    described = iot.describe_thing(thingName=thing)
    assert described["version"] == 1, (
        f"a repeated bare CreateThing must not bump the thing's version; DescribeThing reports "
        f"{described['version']!r}"
    )
    assert described.get("attributes") == {}, (
        f"the thing was created with no attributes, so DescribeThing should report an empty map; "
        f"got {described.get('attributes')!r}"
    )

    # Add an attributePayload to the otherwise idempotent CreateThing.
    code, message = _error(lambda: iot.create_thing(
        thingName=thing, attributePayload={"attributes": {"vpce": "pinned"}}
    ))
    expected = f"Thing {thing} already exists in account with different attributes"
    assert (code, message) == ("ResourceAlreadyExistsException", expected), (
        f"CreateThing on an existing thing WITH an attributePayload raised {code!r}: {message!r}, "
        f"expected ResourceAlreadyExistsException {expected!r} — the bare form is idempotent and "
        f"this form is not"
    )

    # The effect is absent: the refused call did not write the attribute or bump the version.
    described = iot.describe_thing(thingName=thing)
    assert described.get("attributes") == {}, (
        f"the refused CreateThing wrote its attributes anyway: {described.get('attributes')!r}"
    )
    assert described["version"] == 1, (
        f"the refused CreateThing bumped the version to {described['version']!r}"
    )


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises if the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _delete_policy(ctx, name: str) -> None:
    """Detach from every target, drop non-default versions, delete. A failure raises."""
    iot = ctx.client("iot")
    try:
        for target in iot.list_targets_for_policy(policyName=name).get("targets") or []:
            iot.detach_policy(policyName=name, target=target)
        for v in iot.list_policy_versions(policyName=name).get("policyVersions") or []:
            if not v.get("isDefaultVersion"):
                iot.delete_policy_version(policyName=name, policyVersionId=v["versionId"])
        iot.delete_policy(policyName=name)
    except Exception as exc:  # noqa: BLE001
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("ResourceNotFoundException",):
            raise RuntimeError(f"could not delete iot policy {name}: {exc}") from exc


def _delete_thing(ctx, thing: str) -> None:
    """Detach every principal, then delete the thing. A failure raises."""
    iot = ctx.client("iot")
    try:
        for arn in iot.list_thing_principals(thingName=thing).get("principals") or []:
            iot.detach_thing_principal(thingName=thing, principal=arn)
        iot.delete_thing(thingName=thing)
    except Exception as exc:  # noqa: BLE001
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("ResourceNotFoundException",):
            raise RuntimeError(f"could not delete iot thing {thing}: {exc}") from exc


def _delete_cert(ctx, cert_id: str) -> None:
    """Deactivate then force-delete the certificate. A failure raises."""
    iot = ctx.client("iot")
    try:
        iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
        iot.delete_certificate(certificateId=cert_id, forceDelete=True)
    except Exception as exc:  # noqa: BLE001
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("ResourceNotFoundException",):
            raise RuntimeError(f"could not delete iot certificate {cert_id}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
