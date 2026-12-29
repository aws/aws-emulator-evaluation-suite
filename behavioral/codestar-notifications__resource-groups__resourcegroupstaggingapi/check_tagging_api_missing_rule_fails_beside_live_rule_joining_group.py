"""tagging-api-missing-rule-fails-beside-live-rule-joining-group."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tagging-api-missing-rule-fails-beside-live-rule-joining-group"
GROUP = "cross-service"
SERVICES = ["codestar-notifications", "resource-groups", "resourcegroupstaggingapi"]

_RULE_TYPE = "AWS::CodeStarNotifications::NotificationRule"


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResources reports a never-created notification rule ARN in FailedResourcesMap while it
    tags the live rule in the same request, and that tag alone moves the rule into a tag-query group.

    Reference: https://docs.aws.amazon.com/ARG/latest/userguide/supported-resources.html
    """
    csn = ctx.client("codestar-notifications")
    rg = ctx.client("resource-groups")
    tagging = ctx.client("resourcegroupstaggingapi")

    rule_arn = _own_rule(ctx, csn)
    key = "sim2real-member"
    value = ctx.unique_name("m")
    group = _tag_query_group(ctx, rg, key, value)

    before = _group_members(ctx, rg, group)
    assert rule_arn not in before, (
        f"group listed the rule before it carried the {key!r} tag: {len(before)} member(s)"
    )

    ghost_id = hashlib.sha1(ctx.unique_name("ghost").encode()).hexdigest()
    ghost_arn = f"{rule_arn.rsplit('/', 1)[0]}/{ghost_id}"
    failed = tagging.tag_resources(
        ResourceARNList=[ghost_arn, rule_arn], Tags={key: value}
    ).get("FailedResourcesMap", {})
    assert set(failed) == {ghost_arn}, (
        f"FailedResourcesMap should hold only the never-created ARN, got {len(failed)} "
        f"entr(y/ies), live rule present: {rule_arn in failed}, missing one present: "
        f"{ghost_arn in failed}"
    )
    entry = failed[ghost_arn]
    assert entry.get("StatusCode") == 404, f"StatusCode {entry.get('StatusCode')!r}"
    assert entry.get("ErrorCode") == "ResourceNotFoundException", (
        f"ErrorCode {entry.get('ErrorCode')!r}"
    )
    expected = (
        f"The following resource ARN was not found: {ghost_arn}. "
        "Make sure that the resource ARN is correct and then try again."
    )
    assert entry.get("ErrorMessage") == expected, f"ErrorMessage {entry.get('ErrorMessage')!r}"

    code, msg = _error_code(lambda: csn.describe_notification_rule(Arn=ghost_arn))
    assert code == "ResourceNotFoundException", f"describe of the missing rule: {code!r}"
    assert msg == (
        f"A notification rule with the following ID cannot be found: {ghost_id}. "
        "Verify that the notification rule ID is correct, and then try again."
    ), f"describe of the missing rule: {msg!r}"

    owner_tags = _poll(ctx, lambda: _tag_if_set(csn, rule_arn, key), lambda v: v is not None)
    assert owner_tags == value, f"rule's own tag read gives {key}={owner_tags!r}"

    members = _poll(ctx, lambda: _group_members(ctx, rg, group), lambda m: rule_arn in m)
    assert members.get(rule_arn) == _RULE_TYPE, (
        f"group member type {members.get(rule_arn)!r}, rule listed: {rule_arn in members}"
    )
    assert ghost_arn not in members, "the never-created ARN is listed as a group member"
    assert len(members) == 1, f"group holds {len(members)} members, expected only the rule"

    retry = tagging.tag_resources(ResourceARNList=[rule_arn], Tags={key: value})
    assert retry.get("FailedResourcesMap", {}) == {}, (
        f"same tags on the live rule alone failed for {len(retry['FailedResourcesMap'])} ARN(s)"
    )


# ===== helpers =====
def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error_code(fn) -> tuple[str, str]:
    """The refusal's code and message; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("call succeeded where AWS refuses it")


def _own_rule(ctx, csn) -> str:
    """A rule watching the check's own CodeDeploy application, with no targets."""
    cd = ctx.client("codedeploy")
    app = ctx.unique_name("sim2real-xsvc-csn-app-")
    cd.create_application(
        applicationName=app, computePlatform="Server", tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(lambda a=app: cd.delete_application(applicationName=a))
    request = {
        "Name": ctx.unique_name("sim2real-xsvc-rule-"),
        "EventTypeIds": ["codedeploy-application-deployment-failed"],
        "Resource": f"arn:aws:codedeploy:{ctx.region}:{ctx.account}:application:{app}",
        "Targets": [],
        "DetailType": "FULL",
        "Tags": {"sim2real": CHECK},
    }
    # The account's notifications service-linked role may still be forming on first use.
    for attempt in range(10):
        try:
            arn = csn.create_notification_rule(**request)["Arn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConfigurationException" or attempt == 9:
                raise
            pause = min(2 ** attempt, 15)
            left = ctx.time_left()
            if left is not None and left < pause + 60:
                raise
        time.sleep(pause)
    ctx.on_cleanup(
        _teardown(lambda a=arn: csn.delete_notification_rule(Arn=a), "ResourceNotFoundException")
    )
    shape = (
        rf"arn:[^:]+:codestar-notifications:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        r":notificationrule/[0-9a-f]+"
    )
    assert re.fullmatch(shape, arn), f"CreateNotificationRule returned ARN {arn!r}"
    return arn


def _tag_query_group(ctx, rg, key: str, value: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-csn-grp-")
    query = {
        "ResourceTypeFilters": [_RULE_TYPE],
        "TagFilters": [{"Key": key, "Values": [value]}],
    }
    rg.create_group(
        Name=name,
        ResourceQuery={"Type": "TAG_FILTERS_1_0", "Query": json.dumps(query)},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda n=name: rg.delete_group(Group=n), "NotFoundException"))
    return name


def _group_members(ctx, rg, group: str) -> dict:
    """Every member ARN of the group mapped to its resource type, all pages."""
    members, token = {}, None
    while True:
        page = rg.list_group_resources(Group=group, **({"NextToken": token} if token else {}))
        for item in page.get("Resources", []):
            ident = item["Identifier"]
            members[ident["ResourceArn"]] = ident["ResourceType"]
        token = page.get("NextToken")
        if not token:
            return members
        left = ctx.time_left()
        if left is not None and left < 30:
            raise AssertionError("ran out of time paging the group's members")


def _tag_if_set(csn, arn: str, key: str):
    return csn.list_tags_for_resource(Arn=arn).get("Tags", {}).get(key)


def _poll(ctx, read, done):
    """Read until ``done`` holds, bounded by the check's remaining time; returns the last read."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        got = read()
        if done(got) or time.monotonic() >= deadline:
            return got
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
