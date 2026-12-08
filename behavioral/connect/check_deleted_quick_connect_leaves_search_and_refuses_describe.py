"""deleted-quick-connect-leaves-search-and-refuses-describe."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-quick-connect-leaves-search-and-refuses-describe"
GROUP = "quick-connects"
SERVICES = ["connect"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_DESTINATION = "+12065550177"
_SIBLING_DESTINATION = "+12065550178"
_TAG_VALUE = "quick-connect-search"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success raises with what came back."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _budget(ctx, floor_s: float, reserve_s: float) -> float:
    """Seconds a wait may take: what the runner leaves minus a reserve, never under the floor."""
    left = ctx.time_left()
    if left is None:
        return floor_s * 4
    return max(floor_s, left - reserve_s)


def _wait(read, settled, what: str, budget_s: float):
    """Re-read until ``settled(value)`` holds, backing off from 2 s to 10 s between reads."""
    give_up = time.monotonic() + budget_s
    pause_s = 2.0
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() >= give_up:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)
        pause_s = min(pause_s * 1.5, 10.0)


def _instance_gone(connect, instance_id) -> bool:
    try:
        connect.describe_instance(InstanceId=instance_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _search_by_name(connect, instance_id, name, tag_value=None):
    request = {
        "InstanceId": instance_id,
        "SearchCriteria": {
            "StringCondition": {"FieldName": "name", "Value": name, "ComparisonType": "EXACT"}
        },
    }
    if tag_value is not None:
        request["SearchFilter"] = {
            "TagFilter": {"TagCondition": {"TagKey": "sim2real", "TagValue": tag_value}}
        }
    return connect.search_quick_connects(**request)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An exact-name SearchQuickConnects returns only the named quick connect, nothing for an
    absent name, and honours a tag filter; once deleted, Describe and Delete refuse it with
    ResourceNotFoundException and it leaves the search results.

    Reference: https://docs.aws.amazon.com/connect/latest/APIReference/API_SearchQuickConnects.html
    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/quick-connects.html
    """
    connect = ctx.client("connect")
    alias = ctx.unique_name("sim2real-behav-qcs-")

    created_instance = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=alias,
        InboundCallsEnabled=False,
        OutboundCallsEnabled=False,
        Tags={"sim2real": _TAG_VALUE},
    )
    instance_id = created_instance["Id"]
    ctx.on_cleanup(
        _teardown(
            lambda iid=instance_id: connect.delete_instance(InstanceId=iid),
            "ResourceNotFoundException",
        )
    )
    assert re.fullmatch(_UUID, instance_id), f"CreateInstance Id has shape {instance_id!r}"

    status = _wait(
        lambda: connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"],
        lambda s: s in ("ACTIVE", "CREATION_FAILED"),
        "the instance reaching a terminal status",
        _budget(ctx, 120.0, 240.0),
    )
    assert status == "ACTIVE", f"instance settled in {status!r}, expected ACTIVE"

    name = ctx.unique_name("sim2real-behav-qc-")
    description = "Overflow line for the reception desk"
    created = connect.create_quick_connect(
        InstanceId=instance_id,
        Name=name,
        Description=description,
        QuickConnectConfig={
            "QuickConnectType": "PHONE_NUMBER",
            "PhoneConfig": {"PhoneNumber": _DESTINATION},
        },
        Tags={"sim2real": _TAG_VALUE},
    )
    qc_id = created["QuickConnectId"]
    qc_arn = created["QuickConnectARN"]
    ctx.on_cleanup(
        _teardown(
            lambda q=qc_id: connect.delete_quick_connect(InstanceId=instance_id, QuickConnectId=q),
            "ResourceNotFoundException",
        )
    )
    assert re.fullmatch(_UUID, qc_id), f"QuickConnectId has shape {qc_id!r}"
    arn_shape = (
        rf"arn:aws[a-z-]*:connect:{re.escape(ctx.region)}:{ctx.account}:"
        rf"instance/{instance_id}/transfer-destination/{qc_id}"
    )
    assert re.fullmatch(arn_shape, qc_arn), f"QuickConnectARN has shape {qc_arn!r}"

    sibling_name = ctx.unique_name("sim2real-behav-qc-")
    sibling = connect.create_quick_connect(
        InstanceId=instance_id,
        Name=sibling_name,
        QuickConnectConfig={
            "QuickConnectType": "PHONE_NUMBER",
            "PhoneConfig": {"PhoneNumber": _SIBLING_DESTINATION},
        },
    )
    sibling_id = sibling["QuickConnectId"]
    ctx.on_cleanup(
        _teardown(
            lambda q=sibling_id: connect.delete_quick_connect(
                InstanceId=instance_id, QuickConnectId=q
            ),
            "ResourceNotFoundException",
        )
    )
    assert re.fullmatch(_UUID, sibling_id), f"second QuickConnectId has shape {sibling_id!r}"

    sibling_found = _wait(
        lambda: _search_by_name(connect, instance_id, sibling_name),
        lambda r: len(r["QuickConnects"]) > 0,
        "the second quick connect appearing in an exact-name search on its own name",
        _budget(ctx, 60.0, 200.0),
    )
    assert [q["QuickConnectId"] for q in sibling_found["QuickConnects"]] == [sibling_id], (
        f"exact-name search on the second name returned {sibling_found['QuickConnects']!r}"
    )

    found = _wait(
        lambda: _search_by_name(connect, instance_id, name),
        lambda r: len(r["QuickConnects"]) > 0,
        "the new quick connect appearing in an exact-name search",
        _budget(ctx, 60.0, 180.0),
    )
    hits = found["QuickConnects"]
    assert len(hits) == 1, f"exact-name search returned {len(hits)} quick connects: {hits!r}"
    assert found["ApproximateTotalCount"] == 1, (
        f"ApproximateTotalCount is {found.get('ApproximateTotalCount')!r} for one match"
    )
    hit = hits[0]
    assert hit["QuickConnectId"] == qc_id and hit["QuickConnectARN"] == qc_arn, (
        f"search hit names id/ARN {hit.get('QuickConnectId')!r}/{hit.get('QuickConnectARN')!r}, "
        "not the ones CreateQuickConnect returned"
    )
    assert hit["Name"] == name, f"search hit Name is {hit.get('Name')!r}, expected {name!r}"
    assert hit["Description"] == description, (
        f"search hit Description is {hit.get('Description')!r}, expected {description!r}"
    )
    config = hit["QuickConnectConfig"]
    assert config["QuickConnectType"] == "PHONE_NUMBER", (
        f"search hit type is {config.get('QuickConnectType')!r}, expected PHONE_NUMBER"
    )
    assert config["PhoneConfig"] == {"PhoneNumber": _DESTINATION}, (
        f"search hit PhoneConfig is {config.get('PhoneConfig')!r}"
    )
    assert hit["Tags"] == {"sim2real": _TAG_VALUE}, f"search hit Tags are {hit.get('Tags')!r}"

    absent = _search_by_name(connect, instance_id, ctx.unique_name("sim2real-behav-qc-"))
    assert absent["QuickConnects"] == [], (
        f"exact-name search on a name no quick connect has returned {absent['QuickConnects']!r}"
    )

    tagged = _search_by_name(connect, instance_id, name, tag_value=_TAG_VALUE)["QuickConnects"]
    assert [q["QuickConnectId"] for q in tagged] == [qc_id], (
        f"a search filtered on the quick connect's own tag returned {tagged!r}"
    )
    other_tag = _search_by_name(connect, instance_id, name, tag_value=f"{_TAG_VALUE}-other")
    assert other_tag["QuickConnects"] == [], (
        f"a search filtered on a tag value the quick connect lacks returned "
        f"{other_tag['QuickConnects']!r}"
    )

    connect.delete_quick_connect(InstanceId=instance_id, QuickConnectId=qc_id)

    code, message = _refusal(
        lambda: connect.describe_quick_connect(InstanceId=instance_id, QuickConnectId=qc_id)
    )
    assert (code, message) == ("ResourceNotFoundException", "Resource not found"), (
        f"DescribeQuickConnect on the deleted quick connect gave {code!r}: {message!r}"
    )
    code, message = _refusal(
        lambda: connect.delete_quick_connect(InstanceId=instance_id, QuickConnectId=qc_id)
    )
    assert (code, message) == ("ResourceNotFoundException", "Resource not found"), (
        f"a second DeleteQuickConnect gave {code!r}: {message!r}"
    )

    _wait(
        lambda: _search_by_name(connect, instance_id, name),
        lambda r: r["QuickConnects"] == [],
        "the deleted quick connect leaving the exact-name search",
        _budget(ctx, 60.0, 150.0),
    )

    connect.delete_quick_connect(InstanceId=instance_id, QuickConnectId=sibling_id)
    connect.delete_instance(InstanceId=instance_id)
    _wait(
        lambda: _instance_gone(connect, instance_id),
        bool,
        "the instance becoming not found after DeleteInstance",
        _budget(ctx, 60.0, 20.0),
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
