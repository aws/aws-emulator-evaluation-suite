"""service-profile-dr-min-above-dr-max-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-profile-dr-min-above-dr-max-rejected"
GROUP = "service-profiles"
SERVICES = ["iotwireless"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]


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


def _profiles(iw) -> list[dict]:
    """Every service profile, followed page by page with one entry per page."""
    found, token = [], None
    for _ in range(100):
        kwargs = {"MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = iw.list_service_profiles(**kwargs)
        found.extend(page["ServiceProfileList"])
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("ListServiceProfiles kept returning a NextToken after 100 pages")


def _until(ctx, what: str, probe, cap_s: float = 60.0):
    """Poll ``probe`` until it returns something truthy, within the check's remaining time."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(10.0, min(cap_s, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateServiceProfile refuses a DrMin above DrMax and stores nothing, while DrMin equal to
    DrMax is accepted and the profile is listed by ListServiceProfiles until it is deleted.
    """
    iw = ctx.client("iotwireless")
    legal_name = ctx.unique_name("sim2real-sp-dr-ok-")
    refused_name = ctx.unique_name("sim2real-sp-dr-bad-")

    legal = iw.create_service_profile(Name=legal_name, LoRaWAN={"DrMin": 3, "DrMax": 3}, Tags=_TAG)
    legal_id = legal["Id"]
    ctx.on_cleanup(
        _teardown(lambda i=legal_id: iw.delete_service_profile(Id=i), "ResourceNotFoundException")
    )
    read = iw.get_service_profile(Id=legal_id)["LoRaWAN"]
    assert (read["DrMin"], read["DrMax"]) == (3, 3), (
        f"the accepted profile reads DrMin/DrMax {read['DrMin']!r}/{read['DrMax']!r}, expected 3/3"
    )

    try:
        stray = iw.create_service_profile(
            Name=refused_name, LoRaWAN={"DrMin": 4, "DrMax": 3}, Tags=_TAG
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(
            _teardown(lambda i=stray["Id"]: iw.delete_service_profile(Id=i), "ResourceNotFoundException")
        )
        raise AssertionError("a service profile with DrMin 4 above DrMax 3 was created")
    assert got == ("ValidationException", "DrMin 4 should not be larger than DrMax 3"), (
        f"DrMin 4 with DrMax 3 was refused as {got!r}"
    )

    listed = _until(
        ctx,
        "the accepted profile appearing in ListServiceProfiles",
        lambda: [p for p in _profiles(iw) if p.get("Id") == legal_id],
    )
    assert listed[0]["Name"] == legal_name and listed[0]["Arn"] == legal["Arn"], (
        f"the listed entry carries Name {listed[0].get('Name')!r} and a different Arn than the create"
    )
    stray_names = [p for p in _profiles(iw) if p.get("Name") == refused_name]
    assert stray_names == [], f"{len(stray_names)} profile(s) carry the refused profile's name"

    iw.delete_service_profile(Id=legal_id)
    _until(
        ctx,
        "the deleted profile leaving ListServiceProfiles",
        lambda: all(p.get("Id") != legal_id for p in _profiles(iw)),
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
