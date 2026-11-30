"""channel-flow-association-listed-until-disassociated."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "channel-flow-association-listed-until-disassociated"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Messaging is served only from us-east-1 and eu-central-1; a channel flow's processor function
# must sit in the same Region as the AppInstance.
_REGION = "us-east-1"
_HANDLER = "def handler(event, context):\n    return {}\n"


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
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise if not."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _processor(ctx, iam, lam, logs):
    """A processor function the messaging service may invoke from this account; returns its ARN."""
    role = ctx.unique_name("sim2real-flowproc-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-flowproc-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip()}, Timeout=3, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    lam.add_permission(
        FunctionName=fn, StatementId="messaging-invoke", Action="lambda:InvokeFunction",
        Principal="messaging.chime.amazonaws.com", SourceAccount=ctx.account,
    )
    return fn_arn


def _release(messaging, channel, flow, bearer):
    """Disassociate ``flow`` from ``channel`` if the channel still names it."""
    current = messaging.describe_channel(ChannelArn=channel, ChimeBearer=bearer)["Channel"]
    if current.get("ChannelFlowArn") == flow:
        messaging.disassociate_channel_flow(
            ChannelArn=channel, ChannelFlowArn=flow, ChimeBearer=bearer
        )


def _associated(messaging, flow):
    """ChannelArn -> summary for every channel associated with ``flow``, across all pages."""
    found, token = {}, None
    for _ in range(20):
        kwargs = {"NextToken": token} if token else {}
        page = messaging.list_channels_associated_with_channel_flow(
            ChannelFlowArn=flow, MaxResults=1, **kwargs
        )
        for summary in page["Channels"]:
            found[summary["ChannelArn"]] = summary
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("the association listing still issued a NextToken after 20 pages")


def _settle(read, holds, what, budget_s=60.0):
    """Poll ``read()`` until ``holds`` accepts it; a listing may trail the write it follows."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if holds(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s}s; last listing has {len(value)} entries")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A channel associated with a channel flow is listed by ListChannelsAssociatedWithChannelFlow
    with its name, mode, privacy and metadata while a sibling channel is not, and leaves the list
    once disassociated.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)
    lam = ctx.client("lambda", region=_REGION)
    logs = ctx.client("logs", region=_REGION)
    iam = ctx.client("iam")

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-flowlist-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                             "NotFoundException"))
    owner = identity.create_app_instance_user(
        AppInstanceArn=instance,
        AppInstanceUserId=ctx.unique_name("sim2real-owner-"),
        Name="owner",
        ClientRequestToken=uuid.uuid4().hex,
    )["AppInstanceUserArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance_user(AppInstanceUserArn=owner),
                             "NotFoundException"))

    fn_arn = _processor(ctx, iam, lam, logs)
    flow_name = ctx.unique_name("sim2real-flow-")
    for attempt in range(8):
        try:
            flow = messaging.create_channel_flow(
                AppInstanceArn=instance,
                Name=flow_name,
                Processors=[{
                    "Name": "passthrough",
                    "Configuration": {"Lambda": {"ResourceArn": fn_arn,
                                                 "InvocationType": "ASYNC"}},
                    "ExecutionOrder": 1,
                    "FallbackAction": "CONTINUE",
                }],
                ClientRequestToken=uuid.uuid4().hex,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["ChannelFlowArn"]
            break
        except ClientError as exc:
            # The function's invoke permission takes a moment to be honoured.
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: messaging.delete_channel_flow(ChannelFlowArn=flow),
                             "NotFoundException"))

    def new_channel(label, mode, privacy):
        name = ctx.unique_name(f"sim2real-{label}-")
        arn = messaging.create_channel(
            AppInstanceArn=instance, Name=name, Mode=mode, Privacy=privacy,
            Metadata=f"{label}-metadata", ChimeBearer=owner,
            ClientRequestToken=uuid.uuid4().hex, Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ChannelArn"]
        ctx.on_cleanup(_teardown(lambda: messaging.delete_channel(ChannelArn=arn,
                                                                  ChimeBearer=owner),
                                 "NotFoundException"))
        return arn, name

    linked, linked_name = new_channel("linked", "UNRESTRICTED", "PUBLIC")
    sibling, _ = new_channel("sibling", "RESTRICTED", "PRIVATE")

    messaging.associate_channel_flow(ChannelArn=linked, ChannelFlowArn=flow, ChimeBearer=owner)
    ctx.on_cleanup(lambda: _release(messaging, linked, flow, owner))

    listed = _settle(lambda: _associated(messaging, flow), lambda m: linked in m,
                     "the associated channel never appeared")
    assert sibling not in listed, "a channel never associated with the flow is listed under it"
    summary = listed[linked]
    shown = (summary.get("Name"), summary.get("Mode"), summary.get("Privacy"),
             summary.get("Metadata"))
    assert shown == (linked_name, "UNRESTRICTED", "PUBLIC", "linked-metadata"), (
        f"the associated channel is listed as (name-matches={shown[0] == linked_name}, "
        f"{shown[1]!r}, {shown[2]!r}, {shown[3]!r}), expected its own name, "
        f"UNRESTRICTED, PUBLIC, 'linked-metadata'"
    )
    described = messaging.describe_channel(ChannelArn=linked, ChimeBearer=owner)["Channel"]
    assert described.get("ChannelFlowArn") == flow, (
        "DescribeChannel does not name the associated flow as the channel's ChannelFlowArn"
    )

    messaging.disassociate_channel_flow(ChannelArn=linked, ChannelFlowArn=flow, ChimeBearer=owner)
    after = _settle(lambda: _associated(messaging, flow), lambda m: linked not in m,
                    "the disassociated channel stayed listed")
    assert after == {}, f"after disassociation the flow still lists {len(after)} channel(s)"
    released = messaging.describe_channel(ChannelArn=linked, ChimeBearer=owner)["Channel"]
    assert "ChannelFlowArn" not in released, (
        "DescribeChannel still names a ChannelFlowArn after the channel was disassociated"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
