"""list-resources-carries-properties-of-native-log-groups."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resources-carries-properties-of-native-log-groups"
GROUP = "list-properties"
SERVICES = ["cloudcontrol", "logs"]

_TYPE = "AWS::Logs::LogGroup"
_MAX_PAGES = 200


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(cc, wanted):
    """{identifier: Properties document} for each of ``wanted`` that ListResources reports."""
    found = {}
    kwargs = {"TypeName": _TYPE, "MaxResults": 100}
    for _ in range(_MAX_PAGES):
        page = cc.list_resources(**kwargs)
        for desc in page["ResourceDescriptions"]:
            if desc["Identifier"] in wanted:
                found[desc["Identifier"]] = json.loads(desc["Properties"])
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError(f"ListResources for {_TYPE} was still paging after {_MAX_PAGES} pages")


def _native(logs, name):
    rows = [g for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
            if g["logGroupName"] == name]
    assert len(rows) == 1, f"DescribeLogGroups found {len(rows)} groups named {name!r}"
    return rows[0]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListResources for AWS::Logs::LogGroup returns each log group's properties, not just its
    name: two groups made through CloudWatch Logs list with their own retention, class and Arn.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/getting-started.html
    """
    cc = ctx.client("cloudcontrol")
    logs = ctx.client("logs")
    kept = ctx.unique_name("sim2real-xsvc-cclist-a-")
    forever = ctx.unique_name("sim2real-xsvc-cclist-b-")

    logs.create_log_group(logGroupName=kept, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=kept),
                             "ResourceNotFoundException"))
    logs.put_retention_policy(logGroupName=kept, retentionInDays=5)
    logs.create_log_group(logGroupName=forever, tags={"sim2real": CHECK},
                          logGroupClass="INFREQUENT_ACCESS")
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=forever),
                             "ResourceNotFoundException"))

    wanted = {kept, forever}
    deadline = time.monotonic() + 90
    while True:
        found = _listed(cc, wanted)
        if set(found) == wanted and found[kept].get("RetentionInDays") == 5:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"ListResources never reported both groups: {found!r}")
        time.sleep(2)

    for name in (kept, forever):
        props, native = found[name], _native(logs, name)
        assert props.get("LogGroupName") == name, (
            f"listed LogGroupName {props.get('LogGroupName')!r}, expected {name!r}"
        )
        assert props.get("Arn") == native["arn"], (
            f"listed Arn {props.get('Arn')!r}, DescribeLogGroups {native['arn']!r}"
        )
        assert props.get("LogGroupClass") == native["logGroupClass"], (
            f"listed LogGroupClass {props.get('LogGroupClass')!r} for {name!r}, "
            f"DescribeLogGroups {native['logGroupClass']!r}"
        )
    assert found[forever].get("LogGroupClass") == "INFREQUENT_ACCESS", (
        f"listed class {found[forever].get('LogGroupClass')!r}, expected 'INFREQUENT_ACCESS'"
    )
    assert "RetentionInDays" not in found[forever], (
        f"a group with no retention policy lists RetentionInDays "
        f"{found[forever].get('RetentionInDays')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
