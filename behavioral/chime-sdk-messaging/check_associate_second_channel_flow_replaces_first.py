"""associate-second-channel-flow-replaces-first."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-second-channel-flow-replaces-first"
GROUP = "channel-flows"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is served from us-east-1 (not the region), and a processor Lambda must
# live in the Region of the AppInstance whose flow invokes it.
_REGION = "us-east-1"
_NOT_ASSOCIATED = "Channel flow provided in the request is not associated with the channel."
_UNINVOKABLE = (
    "One or more resource Arn provided in the request are invalid as lambda function cannot be "
    "invoked"
)


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=120.0):
    """Delete the function's log group until consecutive reads find it absent."""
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
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn, **kwargs):
    """(code, message) of the AWS error *fn* raises; a success fails the check."""
    try:
        result = fn(**kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    result.pop("ResponseMetadata", None)
    raise AssertionError(
        f"{fn.__name__} was accepted, expected a refusal; it answered keys {sorted(result)!r}"
    )


def _shape(value):
    """A value as a message may show it: identifiers by count or kind, never verbatim."""
    if isinstance(value, list):
        return f"{len(value)} item(s) {[v if isinstance(v, tuple) else 'an ARN' for v in value]!r}"
    if isinstance(value, str):
        return "an ARN"
    return repr(value)


def _until(read, want, what, *, budget_s=60.0):
    """Poll *read* until it returns *want*; raise naming the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {_shape(want)}, last read {_shape(got)}")
        time.sleep(1)


def _handler_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", "def handler(event, context):\n    return None\n")
    return buf.getvalue()


def _processor(ctx, iam, lam, logs):
    """A Lambda that Chime SDK messaging in this account may invoke; returns its ARN."""
    role_name = ctx.unique_name("sim2real-behav-cfrole-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-behav-cfproc-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _handler_zip()},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role takes a few seconds before Lambda can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    lam.add_permission(
        FunctionName=name, StatementId="chime-messaging-invoke",
        Action="lambda:InvokeFunction", Principal="messaging.chime.amazonaws.com",
        SourceAccount=ctx.account,
    )
    return arn


def _flow_arns(messaging, app_instance):
    arns, token = [], None
    while True:
        page = messaging.list_channel_flows(
            AppInstanceArn=app_instance, MaxResults=50, **({"NextToken": token} if token else {})
        )
        arns.extend(f["ChannelFlowArn"] for f in page["ChannelFlows"])
        token = page.get("NextToken")
        if not token:
            return arns


def _channels_on(messaging, flow):
    arns, token = [], None
    while True:
        page = messaging.list_channels_associated_with_channel_flow(
            ChannelFlowArn=flow, MaxResults=50, **({"NextToken": token} if token else {})
        )
        arns.extend(c["ChannelArn"] for c in page["Channels"])
        token = page.get("NextToken")
        if not token:
            return sorted(arns)


def _flow(ctx, messaging, app_instance, processor, channel, bearer, label):
    """A one-processor channel flow; its cleanup first releases any channel still using it."""
    arn = None
    for attempt in range(5):
        try:
            arn = messaging.create_channel_flow(
                AppInstanceArn=app_instance, Name=ctx.unique_name(f"sim2real-behav-{label}-"),
                ClientRequestToken=uuid.uuid4().hex,
                Processors=[{
                    "Name": f"sim2real-{label}",
                    "Configuration": {"Lambda": {"ResourceArn": processor,
                                                 "InvocationType": "ASYNC"}},
                    "ExecutionOrder": 1,
                    "FallbackAction": "CONTINUE",
                }],
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["ChannelFlowArn"]
            break
        except ClientError as exc:
            # The invoke permission just granted can take a moment to be honoured.
            error = exc.response["Error"]
            if error.get("Message") != _UNINVOKABLE or attempt == 4:
                raise
            time.sleep(2 ** attempt)

    def drop(flow=arn):
        if flow not in _flow_arns(messaging, app_instance):
            return
        if channel in _channels_on(messaging, flow):
            messaging.disassociate_channel_flow(
                ChannelArn=channel, ChannelFlowArn=flow, ChimeBearer=bearer
            )
        messaging.delete_channel_flow(ChannelFlowArn=flow)

    ctx.on_cleanup(drop)
    return arn


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Associating a second flow with a channel replaces the first: the channel and both flows'
    channel lists show only the new association, and the replaced flow is free to delete."""
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)
    lam = ctx.client("lambda", region=_REGION)
    logs = ctx.client("logs", region=_REGION)
    iam = ctx.client("iam")

    app_instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-behav-cfai-"), ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(lambda: identity.delete_app_instance(AppInstanceArn=app_instance))
    admin = identity.create_app_instance_user(
        AppInstanceArn=app_instance, AppInstanceUserId=ctx.unique_name("sim2real-behav-admin-"),
        Name="admin", ClientRequestToken=uuid.uuid4().hex,
    )["AppInstanceUserArn"]
    channel = messaging.create_channel(
        AppInstanceArn=app_instance, Name=ctx.unique_name("sim2real-behav-cfch-"),
        Mode="RESTRICTED", Privacy="PRIVATE", ChimeBearer=admin,
        ClientRequestToken=uuid.uuid4().hex, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    ctx.on_cleanup(lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=admin))

    processor = _processor(ctx, iam, lam, logs)
    first = _flow(ctx, messaging, app_instance, processor, channel, admin, "first")
    second = _flow(ctx, messaging, app_instance, processor, channel, admin, "second")

    def channel_flow():
        return messaging.describe_channel(
            ChannelArn=channel, ChimeBearer=admin
        )["Channel"].get("ChannelFlowArn")

    messaging.associate_channel_flow(ChannelArn=channel, ChannelFlowArn=first, ChimeBearer=admin)
    _until(channel_flow, first, "DescribeChannel ChannelFlowArn after the first association")
    _until(lambda: _channels_on(messaging, first), [channel],
           "channels listed under the first flow")

    # A channel carries one flow: associating another replaces it rather than being refused.
    messaging.associate_channel_flow(ChannelArn=channel, ChannelFlowArn=second, ChimeBearer=admin)
    _until(channel_flow, second, "DescribeChannel ChannelFlowArn after the second association")
    _until(lambda: _channels_on(messaging, second), [channel],
           "channels listed under the second flow")
    _until(lambda: _channels_on(messaging, first), [],
           "channels still listed under the replaced flow")

    released = _refusal(messaging.disassociate_channel_flow, ChannelArn=channel,
                        ChannelFlowArn=first, ChimeBearer=admin)
    assert released == ("BadRequestException", _NOT_ASSOCIATED), (
        f"disassociating the replaced flow returned {released!r}, "
        f"expected {('BadRequestException', _NOT_ASSOCIATED)!r}"
    )
    # The replaced flow is free again, so it deletes while the channel keeps the second one.
    messaging.delete_channel_flow(ChannelFlowArn=first)
    _until(lambda: first in _flow_arns(messaging, app_instance), False,
           "the replaced flow listed after its delete")
    assert channel_flow() == second, "deleting the replaced flow detached the channel's flow"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
