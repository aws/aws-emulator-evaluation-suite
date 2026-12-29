"""update-component-configuration-unknown-tier-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-component-configuration-unknown-tier-rejected"
GROUP = "component-configuration"
SERVICES = ["application-insights"]

# The Tier values the service model declares.
_MODEL_TIERS = {
    "CUSTOM",
    "DEFAULT",
    "DOT_NET_CORE",
    "DOT_NET_WORKER",
    "DOT_NET_WEB_TIER",
    "DOT_NET_WEB",
    "SQL_SERVER",
    "SQL_SERVER_ALWAYSON_AVAILABILITY_GROUP",
    "MYSQL",
    "POSTGRESQL",
    "JAVA_JMX",
    "ORACLE",
    "SAP_HANA_MULTI_NODE",
    "SAP_HANA_SINGLE_NODE",
    "SAP_HANA_HIGH_AVAILABILITY",
    "SAP_ASE_SINGLE_NODE",
    "SAP_ASE_HIGH_AVAILABILITY",
    "SQL_SERVER_FAILOVER_CLUSTER_INSTANCE",
    "SHAREPOINT",
    "ACTIVE_DIRECTORY",
    "SAP_NETWEAVER_STANDARD",
    "SAP_NETWEAVER_DISTRIBUTED",
    "SAP_NETWEAVER_HIGH_AVAILABILITY",
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; a failed delete raises unless it is a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_application(ai, group: str) -> None:
    """Delete the application and wait until it no longer describes, so its group can go."""
    try:
        ai.delete_application(ResourceGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            ai.describe_application(ResourceGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"application for {group!r} still described 40 s after its delete")


def _configuration(ai, group: str, component: str, ctx) -> dict:
    """The component's configuration once the application has discovered the component."""
    left = ctx.time_left()
    budget = 300.0 if left is None else max(5.0, min(300.0, left - 90))
    deadline = time.monotonic() + budget
    last = None
    while True:
        try:
            return ai.describe_component_configuration(
                ResourceGroupName=group, ComponentName=component
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            last = exc.response["Error"]
        if time.monotonic() > deadline:
            raise AssertionError(f"component {component!r} never became readable; last {last!r}")
        time.sleep(2)


def _until(read, want, what: str):
    """Poll ``read()`` until it equals ``want``: a write may take a moment to read back."""
    deadline = time.monotonic() + 30
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} read {got!r}, expected {want!r}")
        time.sleep(1)


def _tier_and_monitor(ai, group: str, component: str) -> tuple:
    read = ai.describe_component_configuration(ResourceGroupName=group, ComponentName=component)
    return read.get("Tier"), read.get("Monitor")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """UpdateComponentConfiguration refuses a Tier outside the documented values with a
    ValidationException and leaves the discovered component's DEFAULT tier and monitor flag."""
    s3 = ctx.client("s3")
    rg = ctx.client("resource-groups")
    ai = ctx.client("application-insights")
    group = ctx.unique_name("sim2real-ai-tier-")
    bucket = ctx.unique_name("sim2real-ai-tier-").lower()

    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket,
        Tagging={"TagSet": [{"Key": group, "Value": "tier"}, {"Key": "sim2real", "Value": CHECK}]},
    )

    rg.create_group(
        Name=group,
        ResourceQuery={
            "Type": "TAG_FILTERS_1_0",
            "Query": json.dumps(
                {
                    "ResourceTypeFilters": ["AWS::AllSupported"],
                    "TagFilters": [{"Key": group, "Values": ["tier"]}],
                }
            ),
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda g=group: rg.delete_group(GroupName=g), "NotFoundException"))

    ai.create_application(ResourceGroupName=group, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda g=group: _drop_application(ai, g))

    component = f"arn:aws:s3:::{bucket}"
    before = _configuration(ai, group, component, ctx)
    assert (before.get("Tier"), before.get("Monitor")) == ("DEFAULT", False), (
        f"the discovered bucket component reads {before!r}"
    )

    unknown = "WEB_TIER_UNLISTED"
    # The allowed tiers are listed in a server-chosen order, so they are compared as a set.
    prefix = (
        "1 validation error detected: Value at 'tier' failed to satisfy constraint: "
        "Member must satisfy enum value set: ["
    )
    code, message = _refusal(
        lambda: ai.update_component_configuration(
            ResourceGroupName=group, ComponentName=component, Monitor=True, Tier=unknown
        )
    )
    assert (
        code == "ValidationException" and message.startswith(prefix) and message.endswith("]")
    ), (
        f"updating the component to Tier {unknown!r} answered {code!r}: {message!r}"
    )
    assert set(message[len(prefix) : -1].split(", ")) == _MODEL_TIERS, (
        f"the refusal does not list exactly the model's tiers: {message!r}"
    )
    after = ai.describe_component_configuration(ResourceGroupName=group, ComponentName=component)
    assert (after.get("Tier"), after.get("Monitor")) == ("DEFAULT", False), (
        f"the refused update still changed the component to {after!r}"
    )

    ai.update_component_configuration(
        ResourceGroupName=group,
        ComponentName=component,
        Monitor=True,
        Tier="DEFAULT",
        ComponentConfiguration=json.dumps({"logs": []}),
    )
    _until(
        lambda: _tier_and_monitor(ai, group, component),
        ("DEFAULT", True),
        "after the accepted DEFAULT update, the component",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
