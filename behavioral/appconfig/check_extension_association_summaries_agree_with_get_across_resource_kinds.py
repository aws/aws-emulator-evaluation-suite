"""extension-association-summaries-agree-with-get-across-resource-kinds."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "extension-association-summaries-agree-with-get-across-resource-kinds"
GROUP = "extension-association"
SERVICES = ["appconfig"]

_LABEL = {"sim2real": "appconfig-ext-assoc-relation"}
_FIELDS = ("Id", "ExtensionArn", "ResourceArn")
_ID = re.compile(r"[a-z0-9]{4,7}")


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo`` succeeds or reports one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _summaries(ac, **filters) -> list[dict]:
    """Every ListExtensionAssociations summary for ``filters``, all pages followed."""
    pages = ac.get_paginator("list_extension_associations").paginate(**filters)
    return [item for page in pages for item in page.get("Items", [])]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For associations of one extension with an application, an environment and a configuration
    profile, each ListExtensionAssociations summary matches GetExtensionAssociation on Id,
    ExtensionArn and ResourceArn, and a ResourceIdentifier filter returns only that resource's.
    """
    ac = ctx.client("appconfig")
    gone = "ResourceNotFoundException"

    app = ac.create_application(Name=ctx.unique_name("sim2real-exrel-app-"), Tags=_LABEL)
    app_id = app["Id"]
    assert _ID.fullmatch(app_id), f"application id {app_id!r} is not 4-7 lowercase letters or digits"
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id), gone))
    env_id = ac.create_environment(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-exrel-env-"), Tags=_LABEL
    )["Id"]
    assert _ID.fullmatch(env_id), f"environment id {env_id!r} is not 4-7 lowercase letters or digits"
    ctx.on_cleanup(_teardown(lambda: ac.delete_environment(ApplicationId=app_id, EnvironmentId=env_id), gone))
    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-exrel-cp-"), LocationUri="hosted", Tags=_LABEL
    )["Id"]
    assert _ID.fullmatch(profile_id), f"profile id {profile_id!r} is not 4-7 lowercase letters or digits"
    ctx.on_cleanup(
        _teardown(
            lambda: ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=profile_id),
            gone,
        )
    )

    partition = ac.meta.partition
    ext = ac.create_extension(
        Name=ctx.unique_name("sim2real-exrel-ext-"),
        Description="sim2real association relation",
        Actions={
            "ON_DEPLOYMENT_COMPLETE": [
                {
                    "Name": "announce",
                    "Uri": f"arn:{partition}:events:{ctx.region}:{ctx.account}:event-bus/default",
                }
            ]
        },
        Tags=_LABEL,
    )
    ext_id = ext["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_extension(ExtensionIdentifier=ext_id), gone))
    assert _ID.fullmatch(ext_id), f"extension id {ext_id!r} is not 4-7 lowercase letters or digits"
    assert ext["VersionNumber"] == 1, f"a new extension is version {ext['VersionNumber']!r}, expected 1"
    ext_arn = f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:extension/{ext_id}/1"
    assert ext["Arn"] == ext_arn, f"extension ARN {ext['Arn']!r}, expected {ext_arn!r}"
    base = f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app_id}"
    resources = [base, f"{base}/environment/{env_id}", f"{base}/configurationprofile/{profile_id}"]

    created: dict[str, dict] = {}
    for arn in resources:
        assoc = ac.create_extension_association(ExtensionIdentifier=ext_id, ResourceIdentifier=arn, Tags=_LABEL)
        aid = assoc["Id"]
        ctx.on_cleanup(
            _teardown(lambda a=aid: ac.delete_extension_association(ExtensionAssociationId=a), gone)
        )
        assert isinstance(aid, str) and 1 <= len(aid) <= 2048, f"association id of length {len(aid)} outside 1-2048"
        assert aid not in (ext_id, app_id, env_id, profile_id), "association id repeats another resource's id"
        assert assoc["ExtensionArn"] == ext_arn, "CreateExtensionAssociation names another extension ARN"
        assert assoc["ResourceArn"] == arn, f"CreateExtensionAssociation names resource {assoc['ResourceArn']!r}, expected {arn!r}"
        created[aid] = assoc
    assert len(created) == len(resources), f"associations share ids: {sorted(created)!r}"

    deadline = time.monotonic() + 60
    listed = _summaries(ac, ExtensionIdentifier=ext_id)
    while {s["Id"] for s in listed} != set(created) and time.monotonic() < deadline:
        time.sleep(2)
        listed = _summaries(ac, ExtensionIdentifier=ext_id)
    assert sorted(s["Id"] for s in listed) == sorted(created), (
        f"listing by extension returned {sorted(s['Id'] for s in listed)!r}, expected {sorted(created)!r}"
    )
    assert sorted(s["ResourceArn"] for s in listed) == sorted(resources), (
        f"listed ResourceArns {sorted(s['ResourceArn'] for s in listed)!r}, expected {sorted(resources)!r}"
    )

    for summary in listed:
        got = ac.get_extension_association(ExtensionAssociationId=summary["Id"])
        listed_view = {f: summary.get(f) for f in _FIELDS}
        get_view = {f: got.get(f) for f in _FIELDS}
        assert listed_view == get_view, f"summary {listed_view!r} disagrees with GetExtensionAssociation {get_view!r}"
        assert got["ExtensionArn"] == ext["Arn"], (
            f"association {summary['Id']!r} names extension {got['ExtensionArn']!r}, expected {ext['Arn']!r}"
        )

    for arn in resources:
        scoped = _summaries(ac, ResourceIdentifier=arn)
        mine = [s for s in scoped if s["ExtensionArn"] == ext["Arn"]]
        assert [s["ResourceArn"] for s in mine] == [arn], (
            f"ResourceIdentifier={arn!r} listed this extension's associations for "
            f"{[s['ResourceArn'] for s in mine]!r}"
        )
        strays = sorted({s["ResourceArn"] for s in scoped} - {arn})
        assert strays == [], f"ResourceIdentifier={arn!r} also listed associations of {strays!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
