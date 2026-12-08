"""service-profile-reads-back-lorawan-settings-and-is-gone-after-delete."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-profile-reads-back-lorawan-settings-and-is-gone-after-delete"
GROUP = "service-profiles"
SERVICES = ["iotwireless"]

_SETTINGS = {
    "AddGwMetadata": True,
    "DrMin": 1,
    "DrMax": 3,
    "PrAllowed": False,
    "RaAllowed": False,
    "TxPowerIndexMin": 2,
    "TxPowerIndexMax": 10,
    "NbTransMin": 1,
    "NbTransMax": 2,
}


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetServiceProfile returns the id, ARN, name and LoRaWAN settings the create was given,
    the profile's tags list on its ARN, and after DeleteServiceProfile the read is not found.
    """
    iw = ctx.client("iotwireless")
    name = ctx.unique_name("sim2real-sp-read-")

    made = iw.create_service_profile(
        Name=name, LoRaWAN=dict(_SETTINGS), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    sp_id = made["Id"]
    ctx.on_cleanup(
        _teardown(lambda i=sp_id: iw.delete_service_profile(Id=i), "ResourceNotFoundException")
    )
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", sp_id), (
        f"service profile id is not a UUID: shape {len(sp_id)} chars"
    )
    arn_shape = rf"arn:aws[a-z-]*:iotwireless:{re.escape(ctx.region)}:{ctx.account}:ServiceProfile/{sp_id}"
    assert re.fullmatch(arn_shape, made["Arn"]), (
        f"create returned an ARN not of the form ...:ServiceProfile/<id>: {made['Arn'][-40:]!r}"
    )

    got = iw.get_service_profile(Id=sp_id)
    assert got["Id"] == sp_id, "GetServiceProfile returned a different Id than the create"
    assert got["Arn"] == made["Arn"], "GetServiceProfile returned a different Arn than the create"
    assert got["Name"] == name, f"GetServiceProfile Name is {got['Name']!r}, expected the created name"
    lorawan = got["LoRaWAN"]
    echoed = {k: lorawan.get(k) for k in _SETTINGS}
    assert echoed == _SETTINGS, f"LoRaWAN settings read back as {echoed!r}, expected {_SETTINGS!r}"

    tag_list = iw.list_tags_for_resource(ResourceArn=made["Arn"])["Tags"]
    assert {"Key": "sim2real", "Value": CHECK} in tag_list, (
        f"the create's tag is not listed on the profile: {tag_list!r}"
    )

    iw.delete_service_profile(Id=sp_id)
    code, message = _refusal(lambda: iw.get_service_profile(Id=sp_id))
    expected = (
        "Cannot complete the step because resource is not found, "
        f"with resource type ServiceProfile, resource Id {sp_id}"
    )
    assert (code, message) == ("ResourceNotFoundException", expected), (
        f"reading the deleted profile gave {code!r} / {message.replace(sp_id, '<id>')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
