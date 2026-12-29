"""deleted-notification-rule-leaves-its-tag-group."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-notification-rule-leaves-its-tag-group"
GROUP = "cross-service"
SERVICES = ["codestar-notifications", "resource-groups"]

_RULE_TYPE = "AWS::CodeStarNotifications::NotificationRule"
_MEMBER_KEY = "sim2real-csn-member"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_rule(ctx, csn, resource: str, name: str, member_value: str) -> str:
    """Create a target-less rule on ``resource`` and register its delete; return its ARN.

    The account's first rule can be refused while the service-linked role is being set up,
    so that one refusal is retried, at most 10 times.
    """
    for attempt in range(10):
        try:
            arn = csn.create_notification_rule(
                Name=name,
                EventTypeIds=["codedeploy-application-deployment-succeeded"],
                Resource=resource,
                Targets=[],
                DetailType="BASIC",
                Tags={_MEMBER_KEY: member_value, "sim2real": CHECK},
            )["Arn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ConfigurationException" or attempt == 9:
                raise
            if "service-linked role" not in err.get("Message", ""):
                raise
            time.sleep(min(2 ** attempt, 15))
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: csn.delete_notification_rule(Arn=a),
                                 "ResourceNotFoundException"))
        assert re.fullmatch(
            rf"arn:{csn.meta.partition}:codestar-notifications:{ctx.region}:{ctx.account}"
            r":notificationrule/[a-z0-9]+",
            arn,
        ), "CreateNotificationRule returned an ARN not of a rule in this account and Region"
        return arn
    raise AssertionError("unreachable: the create loop either returns or raises")


def _members(rg, group: str) -> dict:
    """ARN to type of every member ListGroupResources reports, across pages."""
    found = {}
    kwargs = {"Group": group}
    while True:
        page = rg.list_group_resources(**kwargs)
        assert page.get("QueryErrors", []) == [], f"group query errors: {page['QueryErrors']!r}"
        for item in page["Resources"]:
            found[item["Identifier"]["ResourceArn"]] = item["Identifier"]["ResourceType"]
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


def _settle(rg, group: str, want: dict, budget_s: float, label: dict) -> None:
    """Poll the group until its members equal ``want``; raise naming what it lists instead."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _members(rg, group)
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s:.0f}s the group lists {sorted(label.get(a, 'other') for a in got)!r}, "
                f"expected {sorted(label[a] for a in want)!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a notification rule drops it from a tag-based group that matched it, while its
    tagged sibling stays listed, and the deleted rule's ARN no longer resolves.

    Reference: https://docs.aws.amazon.com/ARG/latest/userguide/supported-resources.html
    """
    cd = ctx.client("codedeploy")
    csn = ctx.client("codestar-notifications")
    rg = ctx.client("resource-groups")

    marker = ctx.unique_name("sim2real-xsvc-csngone-")
    app = ctx.unique_name("sim2real-xsvc-csnapp-")
    cd.create_application(applicationName=app, computePlatform="Server",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))
    resource = f"arn:{csn.meta.partition}:codedeploy:{ctx.region}:{ctx.account}:application:{app}"

    doomed = _new_rule(ctx, csn, resource, ctx.unique_name("sim2real-xsvc-csndel-"), marker)
    kept = _new_rule(ctx, csn, resource, ctx.unique_name("sim2real-xsvc-csnkeep-"), marker)
    label = {doomed: "deleted", kept: "kept"}

    group = ctx.unique_name("sim2real-xsvc-csngrp-")
    rg.create_group(
        Name=group,
        ResourceQuery={"Type": "TAG_FILTERS_1_0", "Query": json.dumps({
            "ResourceTypeFilters": ["AWS::AllSupported"],
            "TagFilters": [{"Key": _MEMBER_KEY, "Values": [marker]}],
        })},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(Group=group), "NotFoundException"))

    left = ctx.time_left()
    budget = 180.0 if left is None else max(20.0, min(180.0, (left - 60.0) / 2))

    _settle(rg, group, {doomed: _RULE_TYPE, kept: _RULE_TYPE}, budget, label)

    csn.delete_notification_rule(Arn=doomed)
    _settle(rg, group, {kept: _RULE_TYPE}, budget, label)

    rule_id = doomed.rsplit("/", 1)[1]
    assert re.fullmatch(r"[a-z0-9]+", rule_id), "the deleted rule's id is not lowercase alphanumeric"
    try:
        answer = csn.describe_notification_rule(Arn=doomed)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"the deleted rule still describes: {answer!r}")
    assert got == (
        "ResourceNotFoundException",
        f"A notification rule with the following ID cannot be found: {rule_id}. Verify that the "
        "notification rule ID is correct, and then try again.",
    ), f"describing the deleted rule answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
