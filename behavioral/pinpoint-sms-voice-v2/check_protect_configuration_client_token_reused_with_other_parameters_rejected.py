"""protect-configuration-client-token-reused-with-other-parameters-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "protect-configuration-client-token-reused-with-other-parameters-rejected"
GROUP = "protect-configurations"
SERVICES = ["pinpoint-sms-voice-v2"]

_PROTECT_ID = re.compile(r"^protect-[0-9a-f]{32}$")


def _error_of(fn):
    """The (code, message) ``fn()`` is refused with; an accepted call fails the check."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {accepted!r}")


def _delete_config(sms, config_id: str):
    def undo() -> None:
        try:
            sms.delete_protect_configuration(ProtectConfigurationId=config_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _ids_carrying(sms, key: str, value: str) -> list[str]:
    """Every protect configuration in the account whose tags hold ``key=value``."""
    hits = []
    for page in sms.get_paginator("describe_protect_configurations").paginate():
        for cfg in page["ProtectConfigurations"]:
            held = sms.list_tags_for_resource(ResourceArn=cfg["ProtectConfigurationArn"])["Tags"]
            if {"Key": key, "Value": value} in held:
                hits.append(cfg["ProtectConfigurationId"])
    return sorted(hits)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateProtectConfiguration replayed under one client token returns the first configuration;
    the token sent with different tags is refused and creates nothing, while a fresh token succeeds.
    """
    sms = ctx.client("pinpoint-sms-voice-v2")
    marker = ctx.unique_name("sim2real-protect-")
    token = ctx.unique_name("sim2real-ctok-")
    base_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": "run", "Value": marker}]
    other_tags = base_tags + [{"Key": "variant", "Value": "second"}]

    first = sms.create_protect_configuration(
        ClientToken=token, DeletionProtectionEnabled=False, Tags=base_tags
    )
    first_id = first["ProtectConfigurationId"]
    ctx.on_cleanup(_delete_config(sms, first_id))
    assert _PROTECT_ID.match(first_id), f"ProtectConfigurationId has an unexpected shape: {first_id!r}"
    arn = f"arn:aws:sms-voice:{ctx.region}:{ctx.account}:protect-configuration/{first_id}"
    assert first["ProtectConfigurationArn"] == arn, (
        f"ProtectConfigurationArn has an unexpected shape: {first['ProtectConfigurationArn']!r}"
    )

    replay = sms.create_protect_configuration(
        ClientToken=token, DeletionProtectionEnabled=False, Tags=base_tags
    )
    if replay["ProtectConfigurationId"] != first_id:
        extra = replay["ProtectConfigurationId"]
        ctx.on_cleanup(_delete_config(sms, extra))
    pairs = {
        k: (first[k], replay[k])
        for k in ("ProtectConfigurationId", "ProtectConfigurationArn", "CreatedTimestamp",
                  "AccountDefault", "DeletionProtectionEnabled")
    }
    changed = {k: v for k, v in pairs.items() if v[0] != v[1]}
    assert not changed, f"the identical replay answered differently: {changed!r}"
    assert _ids_carrying(sms, "run", marker) == [first_id], (
        f"after the identical replay this run owns {_ids_carrying(sms, 'run', marker)!r}"
    )

    code, message = _error_of(
        lambda: sms.create_protect_configuration(
            ClientToken=token, DeletionProtectionEnabled=False, Tags=other_tags
        )
    )
    assert (code, message) == ("ConflictException", "Token used for different request"), (
        f"reusing the token with different tags gave {code!r}: {message!r}"
    )
    owned = _ids_carrying(sms, "run", marker)
    assert owned == [first_id], f"the refused create left this run owning {owned!r}"
    kept = sms.list_tags_for_resource(ResourceArn=arn)["Tags"]
    assert {"Key": "variant", "Value": "second"} not in kept, f"the refused tags reached the first: {kept!r}"

    fresh = sms.create_protect_configuration(
        ClientToken=ctx.unique_name("sim2real-ctok-"), DeletionProtectionEnabled=False,
        Tags=other_tags,
    )
    fresh_id = fresh["ProtectConfigurationId"]
    ctx.on_cleanup(_delete_config(sms, fresh_id))
    assert _PROTECT_ID.match(fresh_id), f"the fresh create's id has an unexpected shape: {fresh_id!r}"
    assert fresh_id != first_id, "a fresh token returned the first configuration again"
    both = _ids_carrying(sms, "run", marker)
    assert both == sorted([first_id, fresh_id]), f"this run owns {both!r} after the fresh create"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
