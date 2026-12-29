"""access-profile-list-items-agree-with-their-get-reads."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-profile-list-items-agree-with-their-get-reads"
GROUP = "access-profiles"
SERVICES = ["cloudwatchomni"]

_SUMMARY_KEYS = ("arn", "description", "name", "profileId", "profileType")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _undo(delete, *gone_codes: str):
    """Run ``delete`` at cleanup; only the codes that mean the resource is already gone pass."""

    def go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return go


def _role_trusting_cloudwatch(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-behav-cwo-aprole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "cloudwatch.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _listed_profiles(ctx, cwo, space_id: str) -> list[dict]:
    """Every ListAccessProfiles item of the space, one item per page so the token is followed."""
    items, token = [], None
    while True:
        kwargs = {"spaceId": space_id, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = cwo.list_access_profiles(**kwargs)
        items.extend(page["items"])
        token = page.get("nextToken")
        left = ctx.time_left()
        if not token or (left is not None and left < 30):
            return items


def _poll_listed(ctx, cwo, space_id: str, wanted: set[str]) -> list[dict]:
    """List the space's profiles until every id in ``wanted`` appears, bounded by the budget."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    while True:
        items = _listed_profiles(ctx, cwo, space_id)
        if wanted <= {i["profileId"] for i in items}:
            return items
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListAccessProfiles never listed {len(wanted)} created profile(s); "
                f"it listed {len(items)} item(s)"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control",
      "resource:account-singleton:cloudwatch-domain")
def run(ctx) -> None:
    """Each ListAccessProfiles item, paged one per page, agrees with GetAccessProfile on arn,
    description, name, profileId and profileType, for customer profiles and the seeded one alike.
    """
    cwo = ctx.client("cloudwatchomni")
    iam = ctx.client("iam")

    domain = cwo.create_domain(name=ctx.unique_name("sim2real-behav-cwo-apdom-"),
                               identityProviders=["IAM"])["domain"]
    ctx.on_cleanup(_undo(lambda d=domain["domainId"]: cwo.delete_domain(domainId=d),
                         "ResourceNotFoundException"))
    assert re.fullmatch(r"d-[0-9a-z]{1,25}", domain["domainId"]), (
        f"CreateDomain returned a domainId not shaped d-<base36>: {domain['domainId']!r}"
    )
    role_arn = _role_trusting_cloudwatch(ctx, iam)
    space = cwo.create_space(name=ctx.unique_name("sim2real-behav-cwo-apspace-").lower(),
                             domainId=domain["domainId"], dataAccessRoleArn=role_arn,
                             tags={"sim2real": CHECK})["space"]
    space_id = space["spaceId"]
    # A deleted space answers its own reads as denied rather than not found.
    ctx.on_cleanup(_undo(lambda s=space_id: cwo.delete_space(spaceId=s),
                         "ResourceNotFoundException", "AccessDeniedException"))
    assert re.fullmatch(_UUID, space_id), f"CreateSpace returned a spaceId not a UUID: {space_id!r}"

    described_name = ctx.unique_name("sim2real-behav-cwo-ap-desc-")
    described = cwo.create_access_profile(
        spaceId=space_id, name=described_name, description="read-only view for incident review",
        tags={"sim2real": CHECK})["accessProfile"]
    ctx.on_cleanup(_undo(lambda p=described["profileId"]: cwo.delete_access_profile(
        spaceId=space_id, profileId=p), "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", described["profileId"]), (
        f"CreateAccessProfile returned a malformed profileId: {described['profileId']!r}"
    )
    plain_name = ctx.unique_name("sim2real-behav-cwo-ap-plain-")
    plain = cwo.create_access_profile(spaceId=space_id, name=plain_name,
                                      tags={"sim2real": CHECK})["accessProfile"]
    ctx.on_cleanup(_undo(lambda p=plain["profileId"]: cwo.delete_access_profile(
        spaceId=space_id, profileId=p), "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", plain["profileId"]), (
        f"CreateAccessProfile returned a malformed profileId: {plain['profileId']!r}"
    )

    created = {described["profileId"]: described_name, plain["profileId"]: plain_name}
    listed = _poll_listed(ctx, cwo, space_id, set(created))
    ids = [i["profileId"] for i in listed]
    assert len(ids) == len(set(ids)), f"paging one item per page repeated a profile: {ids!r}"
    assert len(listed) == 3, (
        f"a space with two customer profiles listed {len(listed)} profile(s), expected those two "
        f"and its one seeded profile"
    )

    for item in listed:
        got = cwo.get_access_profile(spaceId=space_id, profileId=item["profileId"])["accessProfile"]
        listed_view = {k: item.get(k) for k in _SUMMARY_KEYS}
        read_view = {k: got.get(k) for k in _SUMMARY_KEYS}
        assert listed_view == read_view, (
            f"the listed item and GetAccessProfile disagree: list {listed_view!r}, get {read_view!r}"
        )
        assert got["spaceId"] == space_id, "GetAccessProfile named another space"

    by_id = {i["profileId"]: i for i in listed}
    for pid, name in created.items():
        assert by_id[pid]["name"] == name, f"a created profile is listed as {by_id[pid]['name']!r}"
        assert by_id[pid]["profileType"] == "CUSTOMER_MANAGED", (
            f"a created profile is listed with type {by_id[pid].get('profileType')!r}"
        )
    assert by_id[described["profileId"]]["description"] == "read-only view for incident review", (
        f"the described profile lists description {by_id[described['profileId']].get('description')!r}"
    )
    assert "description" not in by_id[plain["profileId"]], (
        f"a profile created without a description lists one: "
        f"{by_id[plain['profileId']].get('description')!r}"
    )
    seeded = [i for i in listed if i["profileId"] not in created]
    assert [i["profileType"] for i in seeded] == ["SERVICE_MANAGED"], (
        f"the profile the space seeded is listed with type {[i.get('profileType') for i in seeded]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
