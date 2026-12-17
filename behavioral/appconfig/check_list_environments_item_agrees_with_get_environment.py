"""list-environments-item-agrees-with-get-environment."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-environments-item-agrees-with-get-environment"
GROUP = "environments"
SERVICES = ["appconfig"]

_TAG = {"sim2real": CHECK}
_ID = r"[a-z0-9]{4,7}"
_FIELDS = ("ApplicationId", "Description", "Id", "Monitors", "Name", "State")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _one_per_page(ac, app_id: str) -> dict:
    """Every environment of ``app_id``, read one item per page, keyed by id."""
    found: dict = {}
    pages = ac.get_paginator("list_environments").paginate(
        ApplicationId=app_id, PaginationConfig={"PageSize": 1}
    )
    for page in pages:
        assert len(page["Items"]) <= 1, f"a page of size 1 held {len(page['Items'])} environments"
        for item in page["Items"]:
            assert item["Id"] not in found, f"environment {item['Id']!r} was listed on two pages"
            found[item["Id"]] = item
    return found


def _listing_until(ac, app_id: str, settled, budget_s: float) -> dict:
    """Poll the paged listing of ``app_id`` until ``settled(listing)`` holds."""
    deadline = time.monotonic() + budget_s
    while True:
        listing = _one_per_page(ac, app_id)
        if settled(listing):
            return listing
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the listing never settled within {budget_s:.0f}s; last held {sorted(listing)!r}"
            )
        time.sleep(2)


def _agree(ac, app_id: str, listing: dict, env_id: str, want: dict, when: str) -> None:
    item = listing[env_id]
    got = ac.get_environment(ApplicationId=app_id, EnvironmentId=env_id)
    for field in _FIELDS:
        assert item.get(field) == got.get(field), (
            f"{when}: {field} lists as {item.get(field)!r} but GetEnvironment says {got.get(field)!r}"
        )
    for field, value in want.items():
        assert got.get(field) == value, f"{when}: {field} is {got.get(field)!r}, expected {value!r}"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListEnvironments item equals GetEnvironment on every summary field, is listed only
    under its own application, and follows the environment through update and delete.
    """
    ac = ctx.client("appconfig")
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left - 60))

    apps = {}
    for role in ("home", "other"):
        app_id = ac.create_application(Name=ctx.unique_name(f"sim2real-envrel-{role}-"), Tags=_TAG)["Id"]
        ctx.on_cleanup(_teardown(lambda a=app_id: ac.delete_application(ApplicationId=a),
                                 "ResourceNotFoundException"))
        assert re.fullmatch(_ID, app_id), f"CreateApplication returned an id of unexpected form: {app_id!r}"
        apps[role] = app_id
    home = apps["home"]

    specs = {
        "lake": {"Name": ctx.unique_name("sim2real-lake-"), "Description": "west ring, canary hosts"},
        "ridge": {"Name": ctx.unique_name("sim2real-ridge-")},
        "delta": {"Name": ctx.unique_name("sim2real-delta-"), "Description": "east ring"},
    }
    ids: dict[str, str] = {}
    for label, spec in specs.items():
        env_id = ac.create_environment(ApplicationId=home, Tags=_TAG, **spec)["Id"]
        ctx.on_cleanup(_teardown(
            lambda e=env_id: ac.delete_environment(ApplicationId=home, EnvironmentId=e),
            "ResourceNotFoundException"))
        assert re.fullmatch(_ID, env_id), f"CreateEnvironment returned an id of unexpected form: {env_id!r}"
        ids[label] = env_id
    stray = ac.create_environment(
        ApplicationId=apps["other"], Name=ctx.unique_name("sim2real-stray-"), Tags=_TAG
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(ApplicationId=apps["other"], EnvironmentId=stray),
        "ResourceNotFoundException"))
    assert re.fullmatch(_ID, stray), f"CreateEnvironment returned an id of unexpected form: {stray!r}"

    wanted = set(ids.values())
    listing = _listing_until(
        ac, home,
        lambda found: set(found) == wanted
        and all(i.get("State") == "ReadyForDeployment" for i in found.values()),
        budget,
    )
    assert stray not in listing, "an environment of another application was listed under this one"
    for label, env_id in ids.items():
        want = {"ApplicationId": home, "Id": env_id, "State": "ReadyForDeployment", **specs[label]}
        want.setdefault("Description", None)
        _agree(ac, home, listing, env_id, want, f"after create, {label}")

    renamed = ctx.unique_name("sim2real-ridge-renamed-")
    ac.update_environment(ApplicationId=home, EnvironmentId=ids["ridge"], Name=renamed,
                          Description="north ring, added later")
    listing = _listing_until(
        ac, home, lambda found: found.get(ids["ridge"], {}).get("Name") == renamed, budget
    )
    _agree(ac, home, listing, ids["ridge"],
           {"Name": renamed, "Description": "north ring, added later", "State": "ReadyForDeployment"},
           "after update, ridge")
    _agree(ac, home, listing, ids["lake"], {"Name": specs["lake"]["Name"]}, "after update, lake")

    ac.delete_environment(ApplicationId=home, EnvironmentId=ids["delta"])
    listing = _listing_until(ac, home, lambda found: ids["delta"] not in found, budget)
    assert set(listing) == wanted - {ids["delta"]}, (
        f"after delete the application lists {len(listing)} environments, expected the other two"
    )
    code, message = _refusal(
        lambda: ac.get_environment(ApplicationId=home, EnvironmentId=ids["delta"])
    )
    assert code == "ResourceNotFoundException", f"GetEnvironment of the deleted environment gave {code!r}"
    assert message == (
        f"Environment with Application Id {home} and Environment Id {ids['delta']} "
        f"could not be found for account {ctx.account}."
    ), f"GetEnvironment of the deleted environment said {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
