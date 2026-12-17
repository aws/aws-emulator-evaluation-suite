"""kms-key-on-a-non-hosted-profile-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kms-key-on-a-non-hosted-profile-rejected"
GROUP = "configuration-source"
SERVICES = ["appconfig"]

_TAG = {"sim2real": "kms-key-hosted-only"}
_ID_SHAPE = re.compile(r"[a-z0-9]{4,7}")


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


def _rejection(fn):
    """Code and message of the refusal; raises when the call is accepted."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted: profile {out.get('Id')!r}")


def _remove_application(ac, app_id):
    """Delete every profile still under the application, then the application."""
    pages = ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id)
    for item in [i for p in pages for i in p["Items"]]:
        ac.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=item["Id"], DeletionProtectionCheck="BYPASS"
        )
    ac.delete_application(ApplicationId=app_id)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A KmsKeyIdentifier is used only for hosted profiles: a CodePipeline profile naming one is
    refused with BadRequestException, and the same profile without the key is created.
    """
    ac = ctx.client("appconfig")

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-kmshost-app-"), Tags=_TAG)["Id"]
    assert _ID_SHAPE.fullmatch(app_id), f"CreateApplication answered Id {app_id!r}, not 4-7 [a-z0-9]"
    ctx.on_cleanup(
        _teardown(lambda: _remove_application(ac, app_id), "ResourceNotFoundException")
    )

    name = ctx.unique_name("sim2real-kmshost-cp-")
    location = f"codepipeline://{name}"
    key_alias = f"alias/{ctx.unique_name('sim2real-kmshost-key-')}"
    got = _rejection(
        lambda: ac.create_configuration_profile(
            ApplicationId=app_id,
            Name=name,
            LocationUri=location,
            KmsKeyIdentifier=key_alias,
            Tags=_TAG,
        )
    )
    assert got == (
        "BadRequestException",
        "KmsKeyIdentifier applies only to AppConfig hosted configuration data. For non-hosted "
        "configuration sources, configure encryption in the corresponding service.",
    ), (
        f"a CodePipeline profile with KmsKeyIdentifier answered {got!r}"
    )

    made = ac.create_configuration_profile(
        ApplicationId=app_id, Name=name, LocationUri=location, Tags=_TAG
    )
    made_id = made["Id"]
    assert _ID_SHAPE.fullmatch(made_id), f"CreateConfigurationProfile answered Id {made_id!r}"
    ctx.on_cleanup(
        _teardown(
            lambda: ac.delete_configuration_profile(
                ApplicationId=app_id,
                ConfigurationProfileId=made_id,
                DeletionProtectionCheck="BYPASS",
            ),
            "ResourceNotFoundException",
        )
    )
    read = ac.get_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=made_id)
    assert "KmsKeyArn" not in read and "KmsKeyIdentifier" not in read, (
        f"the key-less CodePipeline profile reads back key fields "
        f"{read.get('KmsKeyArn')!r} / {read.get('KmsKeyIdentifier')!r}"
    )
    pages = ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id)
    ids = [i["Id"] for p in pages for i in p["Items"]]
    assert ids == [made_id], f"the application lists profiles {ids!r}; expected only {made_id!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
