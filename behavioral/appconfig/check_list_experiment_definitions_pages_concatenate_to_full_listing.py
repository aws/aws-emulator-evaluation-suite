"""list-experiment-definitions-pages-concatenate-to-full-listing."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-experiment-definitions-pages-concatenate-to-full-listing"
GROUP = "pagination"
SERVICES = ["appconfig"]

_LABEL = {"sim2real": "appconfig-exp-def-paging"}
_FLAG = "paging_flag"
_DEFINITIONS = 3
_PAGE_CAP = 10  # three definitions at one per page end within four pages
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


def _walk(ac, app_id: str, page_size: int) -> tuple[list[str], list[int], str | None]:
    """Follow NextToken from the first page; returns ids in page order, page sizes, last token."""
    ids: list[str] = []
    sizes: list[int] = []
    token = None
    for _ in range(_PAGE_CAP):
        kwargs = {"ApplicationIdentifier": app_id, "MaxResults": page_size}
        if token:
            kwargs["NextToken"] = token
        page = ac.list_experiment_definitions(**kwargs)
        items = page.get("Items", [])
        sizes.append(len(items))
        ids.extend(item["Id"] for item in items)
        token = page.get("NextToken")
        if not token:
            return ids, sizes, None
    raise AssertionError(f"listing still returned a NextToken after {_PAGE_CAP} pages: {sizes!r}")


def _unpaged(ac, app_id: str) -> list[str]:
    """Every definition id under the application, following any token the service hands back."""
    ids: list[str] = []
    for page in ac.get_paginator("list_experiment_definitions").paginate(ApplicationIdentifier=app_id):
        ids.extend(item["Id"] for item in page.get("Items", []))
    return ids


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListExperimentDefinitions paged one item at a time yields every definition of the application
    exactly once, and the concatenated pages equal the unpaged listing.

    Reference: https://docs.aws.amazon.com/appconfig/2019-10-09/APIReference/API_ListExperimentDefinitions.html
    """
    ac = ctx.client("appconfig")
    gone = "ResourceNotFoundException"

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-expage-app-"), Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id), gone))
    assert _ID.fullmatch(app_id), f"application id {app_id!r} is not 4-7 lowercase letters or digits"
    env_id = ac.create_environment(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-expage-env-"), Tags=_LABEL
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_environment(ApplicationId=app_id, EnvironmentId=env_id), gone))
    assert _ID.fullmatch(env_id), f"environment id {env_id!r} is not 4-7 lowercase letters or digits"
    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id,
        Name=ctx.unique_name("sim2real-expage-flags-"),
        LocationUri="hosted",
        Type="AWS.AppConfig.FeatureFlags",
        Tags=_LABEL,
    )["Id"]
    ctx.on_cleanup(
        _teardown(
            lambda: ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=profile_id),
            gone,
        )
    )
    assert _ID.fullmatch(profile_id), f"profile id {profile_id!r} is not 4-7 lowercase letters or digits"
    flags = {"version": "1", "flags": {_FLAG: {"name": _FLAG}}, "values": {_FLAG: {"enabled": False}}}
    version = ac.create_hosted_configuration_version(
        ApplicationId=app_id,
        ConfigurationProfileId=profile_id,
        Content=json.dumps(flags).encode(),
        ContentType="application/json",
    )["VersionNumber"]
    ctx.on_cleanup(
        _teardown(
            lambda: ac.delete_hosted_configuration_version(
                ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=version
            ),
            gone,
        )
    )
    assert version == 1, f"the first hosted version of a new profile is {version!r}, expected 1"

    created: list[str] = []
    for n in range(_DEFINITIONS):
        definition_id = ac.create_experiment_definition(
            ApplicationIdentifier=app_id,
            Name=ctx.unique_name(f"sim2real-expage-def{n}-"),
            ConfigurationProfileIdentifier=profile_id,
            EnvironmentIdentifier=env_id,
            FlagKey=_FLAG,
            Control={"Weight": 60.0, "FlagValue": {"Enabled": False}},
            Treatments=[{"Weight": 40.0, "FlagValue": {"Enabled": True}}],
            AudienceRule='(eq $tier "gold")',
            Tags=_LABEL,
        )["Id"]
        ctx.on_cleanup(
            _teardown(
                lambda d=definition_id: ac.delete_experiment_definition(
                    ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=d, DeleteType="DESTROY"
                ),
                gone,
            )
        )
        assert _ID.fullmatch(definition_id), (
            f"experiment definition id {definition_id!r} is not 4-7 lowercase letters or digits"
        )
        created.append(definition_id)
    assert len(set(created)) == _DEFINITIONS, f"create returned repeated ids: {created!r}"

    # A listing read right after the creates may lag; wait until all three are listed.
    deadline = time.monotonic() + 60
    full = _unpaged(ac, app_id)
    while set(full) != set(created) and time.monotonic() < deadline:
        time.sleep(2)
        full = _unpaged(ac, app_id)
    assert sorted(full) == sorted(created), (
        f"the unpaged listing of the application holds {sorted(full)!r}, expected {sorted(created)!r}"
    )

    paged, sizes, last_token = _walk(ac, app_id, 1)
    assert all(size <= 1 for size in sizes), f"MaxResults=1 returned page sizes {sizes!r}"
    assert len(paged) == len(set(paged)), f"paging returned a definition twice: {paged!r}"
    assert sorted(paged) == sorted(full), (
        f"concatenated pages {sorted(paged)!r} differ from the unpaged listing {sorted(full)!r}"
    )
    assert sum(1 for size in sizes if size == 1) == _DEFINITIONS, (
        f"expected one non-empty page per definition, got page sizes {sizes!r}"
    )
    assert last_token is None, f"the last page still carried a NextToken: {last_token!r}"

    pairs, pair_sizes, _ = _walk(ac, app_id, 2)
    assert pair_sizes[0] == 2, f"MaxResults=2 over three definitions gave a first page of {pair_sizes[0]!r}"
    assert sorted(pairs) == sorted(full), (
        f"pages of two {sorted(pairs)!r} differ from the unpaged listing {sorted(full)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
