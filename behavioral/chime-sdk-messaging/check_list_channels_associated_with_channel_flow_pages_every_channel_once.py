"""list-channels-associated-with-channel-flow-pages-every-channel-once."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channels-associated-with-channel-flow-pages-every-channel-once"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is served from us-east-1, and a processor must share its AppInstance's Region.
_REGION = "us-east-1"

_HANDLER = "def handler(event, context):\n    return {}\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, reads: int = 3, budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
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
            time.sleep(2)


def _processor(ctx, app_instance) -> str:
    """A check-owned Lambda that Chime SDK messaging may invoke for this AppInstance only."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda", region=_REGION)
    logs = ctx.client("logs", region=_REGION)
    role = ctx.unique_name("sim2real-flowproc-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    fn = role
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A role IAM just created can take a few seconds to become assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.add_permission(
        FunctionName=fn, StatementId="chime-messaging-processor",
        Action="lambda:InvokeFunction", Principal="messaging.chime.amazonaws.com",
        SourceAccount=ctx.account,
        SourceArn=f"arn:aws:chime:{_REGION}:{ctx.account}:app-instance/*",
    )
    return fn_arn


def _create_flow(ctx, messaging, app_instance, fn_arn, label) -> str:
    """A one-processor channel flow; the first create may race the new invoke permission."""
    for attempt in range(6):
        try:
            arn = messaging.create_channel_flow(
                AppInstanceArn=app_instance,
                Name=ctx.unique_name(f"sim2real-flow-{label}-"),
                ClientRequestToken=uuid.uuid4().hex,
                Processors=[{
                    "Name": f"processor-{label}",
                    "Configuration": {"Lambda": {"ResourceArn": fn_arn, "InvocationType": "ASYNC"}},
                    "ExecutionOrder": 1,
                    "FallbackAction": "CONTINUE",
                }],
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["ChannelFlowArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 5:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: messaging.delete_channel_flow(ChannelFlowArn=arn),
                             "NotFoundException"))
    return arn


def _associated(messaging, flow):
    """Every page of ListChannelsAssociatedWithChannelFlow at size one, as lists of channel arns."""
    pages, token = [], None
    for _ in range(10):
        page = messaging.list_channels_associated_with_channel_flow(
            ChannelFlowArn=flow, MaxResults=1,
            **({"NextToken": token} if token else {}),
        )
        pages.append([c["ChannelArn"] for c in page["Channels"]])
        token = page.get("NextToken")
        if not token:
            return pages
    raise AssertionError("the associated-channel listing still issued tokens after 10 pages")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Paging the channels associated with a flow one at a time lists each of its three channels
    exactly once and ends on a page with no NextToken; a disassociated channel leaves the list.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    app_instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-assoc-ai-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=app_instance),
                             "NotFoundException"))
    owner = identity.create_app_instance_user(
        AppInstanceArn=app_instance,
        AppInstanceUserId=ctx.unique_name("sim2real-assoc-owner-"),
        Name="owner",
        ClientRequestToken=uuid.uuid4().hex,
    )["AppInstanceUserArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance_user(AppInstanceUserArn=owner),
                             "NotFoundException"))

    fn_arn = _processor(ctx, app_instance)
    flow = _create_flow(ctx, messaging, app_instance, fn_arn, "assoc")

    channels = []
    for n in range(3):
        arn = messaging.create_channel(
            AppInstanceArn=app_instance,
            Name=ctx.unique_name(f"sim2real-assoc-ch{n}-"),
            Mode="RESTRICTED",
            Privacy="PRIVATE",
            ChimeBearer=owner,
            ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ChannelArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: messaging.delete_channel(ChannelArn=a, ChimeBearer=owner),
            "NotFoundException"))
        messaging.associate_channel_flow(ChannelArn=arn, ChannelFlowArn=flow, ChimeBearer=owner)
        channels.append(arn)

    deadline = time.monotonic() + 60
    while True:
        pages = _associated(messaging, flow)
        if sorted(a for p in pages for a in p) == sorted(channels) or time.monotonic() > deadline:
            break
        time.sleep(2)
    listed = [a for p in pages for a in p]
    assert sorted(listed) == sorted(channels), (
        f"paging listed {len(listed)} entries ({len(set(listed))} distinct, "
        f"{len(set(listed) & set(channels))} of the 3 associated channels)"
    )
    assert all(len(p) <= 1 for p in pages) and len(pages) >= 3, (
        f"pages requested at size one over three channels had sizes {[len(p) for p in pages]!r}"
    )

    dropped, kept = channels[0], channels[1:]
    messaging.disassociate_channel_flow(ChannelArn=dropped, ChannelFlowArn=flow, ChimeBearer=owner)
    described = messaging.describe_channel(ChannelArn=dropped, ChimeBearer=owner)["Channel"]
    assert "ChannelFlowArn" not in described, (
        "the disassociated channel still describes a ChannelFlowArn"
    )
    deadline = time.monotonic() + 60
    while True:
        after = [a for p in _associated(messaging, flow) for a in p]
        if sorted(after) == sorted(kept) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(after) == sorted(kept), (
        f"after one disassociation the listing held {len(after)} entries "
        f"({len(set(after) & set(kept))} of the 2 still associated, "
        f"{'including' if dropped in after else 'without'} the dropped one)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
