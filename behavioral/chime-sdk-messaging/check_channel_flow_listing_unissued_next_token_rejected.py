"""channel-flow-listing-unissued-next-token-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "channel-flow-listing-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Messaging is served only from us-east-1 and eu-central-1; a channel flow's processor function
# must sit in the same Region as the AppInstance.
_REGION = "us-east-1"
_SOURCE = "def handler(event, context):\n    return None\n"
_EXPECTED = (
    "ValidationException",
    "Pagination token exception in operation 'ListChannelsAssociatedWithChannelFlow': "
    "decryption error",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=60.0):
    """Delete log group ``name`` until ``reads`` consecutive reads miss it; raise if it persists."""
    deadline = time.monotonic() + budget_s
    misses = 0
    while misses < reads:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _function(ctx, iam, lam, logs):
    """A do-nothing function messaging may invoke from this account; returns its ARN."""
    role = ctx.unique_name("sim2real-flowtok-")
    assume = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "lambda.amazonaws.com"}}]})
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=assume,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("main.py", _SOURCE)
    name = ctx.unique_name("sim2real-flowtok-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=3, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda cannot assume a role IAM has not finished propagating.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    lam.add_permission(
        FunctionName=name, StatementId="chime-messaging", Action="lambda:InvokeFunction",
        Principal="messaging.chime.amazonaws.com", SourceAccount=ctx.account,
    )
    return arn


def _detach(messaging, channel, flow, bearer):
    """Disassociate ``flow`` from ``channel`` while the channel still names it."""
    channel_now = messaging.describe_channel(ChannelArn=channel, ChimeBearer=bearer)["Channel"]
    if channel_now.get("ChannelFlowArn") == flow:
        messaging.disassociate_channel_flow(
            ChannelArn=channel, ChannelFlowArn=flow, ChimeBearer=bearer
        )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListChannelsAssociatedWithChannelFlow refuses a NextToken it never issued with
    ValidationException, while the token it issued resumes on the flow's other channel.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)
    lam = ctx.client("lambda", region=_REGION)
    logs = ctx.client("logs", region=_REGION)
    iam = ctx.client("iam")

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-flowtok-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                             "NotFoundException"))
    creator = identity.create_app_instance_user(
        AppInstanceArn=instance,
        AppInstanceUserId=ctx.unique_name("sim2real-creator-"),
        Name="creator",
        ClientRequestToken=uuid.uuid4().hex,
    )["AppInstanceUserArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance_user(AppInstanceUserArn=creator),
                             "NotFoundException"))

    processor = _function(ctx, iam, lam, logs)
    for attempt in range(8):
        try:
            flow = messaging.create_channel_flow(
                AppInstanceArn=instance,
                Name=ctx.unique_name("sim2real-flowtok-"),
                Processors=[{
                    "Name": "noop",
                    "Configuration": {"Lambda": {"ResourceArn": processor,
                                                 "InvocationType": "ASYNC"}},
                    "ExecutionOrder": 1,
                    "FallbackAction": "ABORT",
                }],
                ClientRequestToken=uuid.uuid4().hex,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["ChannelFlowArn"]
            break
        except ClientError as exc:
            # A fresh invoke permission can lag the call that adds it.
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: messaging.delete_channel_flow(ChannelFlowArn=flow),
                             "NotFoundException"))

    channels = []
    for label in ("north", "south"):
        arn = messaging.create_channel(
            AppInstanceArn=instance, Name=ctx.unique_name(f"sim2real-{label}-"),
            Mode="UNRESTRICTED", Privacy="PUBLIC", ChimeBearer=creator,
            ClientRequestToken=uuid.uuid4().hex, Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ChannelArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: messaging.delete_channel(ChannelArn=a,
                                                                        ChimeBearer=creator),
                                 "NotFoundException"))
        messaging.associate_channel_flow(ChannelArn=arn, ChannelFlowArn=flow, ChimeBearer=creator)
        ctx.on_cleanup(lambda a=arn: _detach(messaging, a, flow, creator))
        channels.append(arn)

    deadline = time.monotonic() + 60
    while True:
        first = messaging.list_channels_associated_with_channel_flow(
            ChannelFlowArn=flow, MaxResults=1
        )
        issued = first.get("NextToken")
        if issued:
            break
        # Wait for both associations to be listed before a one-entry page must page on.
        if time.monotonic() > deadline:
            raise AssertionError(
                f"a one-entry page over two associated channels issued no NextToken: {first!r}"
            )
        time.sleep(1)
    first_arns = [c["ChannelArn"] for c in first["Channels"]]
    assert len(first_arns) == 1 and first_arns[0] in channels, (
        f"the first one-entry page held {len(first_arns)} channel(s), "
        f"own={[a in channels for a in first_arns]!r}"
    )

    # The issued token with its tail overwritten: same length and alphabet, never issued.
    tail = "B" * 8 if issued.endswith("A" * 8) else "A" * 8
    got = _refusal(lambda: messaging.list_channels_associated_with_channel_flow(
        ChannelFlowArn=flow, MaxResults=1, NextToken=issued[:-8] + tail
    ))
    assert got == _EXPECTED, f"an altered NextToken was answered {got!r}, expected {_EXPECTED!r}"

    second = messaging.list_channels_associated_with_channel_flow(
        ChannelFlowArn=flow, MaxResults=1, NextToken=issued
    )
    second_arns = [c["ChannelArn"] for c in second["Channels"]]
    assert set(first_arns + second_arns) == set(channels), (
        f"the issued NextToken resumed on {len(second_arns)} channel(s); together the two pages "
        f"cover {len(set(first_arns + second_arns) & set(channels))} of the 2 associated channels"
    )
    assert not second.get("NextToken"), "the page holding the last association issued a NextToken"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
