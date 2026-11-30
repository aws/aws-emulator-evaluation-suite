"""list-channel-flows-reflects-update-and-delete."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channel-flows-reflects-update-and-delete"
GROUP = "channel-flow"
SERVICES = ["chime-sdk-messaging"]

# Amazon Chime SDK messaging is served in us-east-1 and not in us-west-2; a processor Lambda must
# sit in the Region of the AppInstance.
_REGION = "us-east-1"
_DENIED = "You do not have sufficient access"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted instead of refused: {answer!r}")


def _drop_log_group(logs, name: str) -> None:
    """Remove ``name``, re-deleting a late recreation, until three consecutive reads miss it."""
    misses, deadline = 0, time.monotonic() + 30
    while misses < 3:
        present = [g for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
                   if g["logGroupName"] == name]
        misses = 0 if present else misses + 1
        if present:
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if misses < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} still present after repeated deletes")
            time.sleep(2)


def _invokable_function(ctx, iam, lam, logs) -> str:
    """An idle Lambda processor that messaging in this account may invoke; returns its ARN."""
    role_name = ctx.unique_name("sim2real-flowrw-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    code = io.BytesIO()
    with zipfile.ZipFile(code, "w") as archive:
        archive.writestr("processor.py", "def main(event, context):\n    return {}\n")

    name = ctx.unique_name("sim2real-flowrw-fn-")
    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="processor.main", Code={"ZipFile": code.getvalue()},
                Timeout=3, MemorySize=128, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # The role becomes assumable by Lambda only once IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.add_permission(
        FunctionName=name, StatementId="messaging-invoke", Action="lambda:InvokeFunction",
        Principal="messaging.chime.amazonaws.com", SourceAccount=ctx.account,
    )
    return arn


def _listed(messaging, instance) -> dict:
    """Flow ARN -> summary for every flow the AppInstance lists, across all pages."""
    found, token = {}, None
    for _ in range(20):
        page = messaging.list_channel_flows(
            AppInstanceArn=instance, MaxResults=2, **({"NextToken": token} if token else {})
        )
        found.update({f["ChannelFlowArn"]: f for f in page["ChannelFlows"]})
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("ListChannelFlows never reached a page without a NextToken")


def _converge(messaging, instance, holds, what) -> dict:
    found = _listed(messaging, instance)
    for _ in range(20):
        if holds(found):
            return found
        time.sleep(2)
        found = _listed(messaging, instance)
    raise AssertionError(f"{what}; the AppInstance lists {len(found)} flow(s)")


def _arn_form(arn: str, pattern: str, what: str) -> None:
    assert re.fullmatch(pattern, arn), f"the {what} ARN is not in its documented form: {arn!r}"


def _step(processor) -> tuple:
    lam = processor["Configuration"]["Lambda"]
    return (processor["Name"], processor["ExecutionOrder"], processor["FallbackAction"],
            lam["ResourceArn"], lam["InvocationType"])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListChannelFlows lists a flow just created with its processor, then the processor an
    UpdateChannelFlow wrote, and drops it once deleted, when DescribeChannelFlow refuses it."""
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)
    iam = ctx.client("iam")
    lam = ctx.client("lambda", region=_REGION)
    logs = ctx.client("logs", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-flowrw-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    _arn_form(instance, rf"arn:aws:chime:{re.escape(_REGION)}:{re.escape(ctx.account)}"
              r":app-instance/[0-9a-f][0-9a-f-]*", "AppInstance")
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                             "NotFoundException"))
    fn_arn = _invokable_function(ctx, iam, lam, logs)

    name = ctx.unique_name("sim2real-flowrw-flow-")
    flow = messaging.create_channel_flow(
        AppInstanceArn=instance,
        Name=name,
        ClientRequestToken=uuid.uuid4().hex,
        Processors=[{
            "Name": "redactor",
            "Configuration": {"Lambda": {"ResourceArn": fn_arn, "InvocationType": "ASYNC"}},
            "ExecutionOrder": 1,
            "FallbackAction": "ABORT",
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelFlowArn"]
    _arn_form(flow, rf"{re.escape(instance)}/channel-flow/[0-9a-f][0-9a-f-]*", "channel flow")
    # A deleted flow answers later calls with ForbiddenException, so cleanup deletes it only if
    # the check has not already done so.
    deleted = []
    ctx.on_cleanup(lambda: deleted or messaging.delete_channel_flow(ChannelFlowArn=flow))

    created = _converge(messaging, instance, lambda f: flow in f,
                        "the flow just created never appeared in ListChannelFlows")
    assert list(created) == [flow], f"a fresh AppInstance lists {len(created)} flow(s), not one"
    assert created[flow]["Name"] == name, "the listed flow does not carry the name it was given"
    assert [_step(p) for p in created[flow]["Processors"]] == [
        ("redactor", 1, "ABORT", fn_arn, "ASYNC")
    ], f"the listed processors differ from those created: {created[flow]['Processors']!r}"

    renamed = ctx.unique_name("sim2real-flowrw-renamed-")
    scrubber = [{
        "Name": "scrubber",
        "Configuration": {"Lambda": {"ResourceArn": fn_arn, "InvocationType": "ASYNC"}},
        "ExecutionOrder": 1,
        "FallbackAction": "CONTINUE",
    }]
    messaging.update_channel_flow(ChannelFlowArn=flow, Name=renamed, Processors=scrubber)
    updated = _converge(messaging, instance,
                        lambda f: flow in f and f[flow]["Name"] == renamed,
                        "ListChannelFlows never showed the updated flow")
    assert [_step(p) for p in updated[flow]["Processors"]] == [
        ("scrubber", 1, "CONTINUE", fn_arn, "ASYNC")
    ], f"the listing kept stale processors after the update: {updated[flow]['Processors']!r}"
    described = messaging.describe_channel_flow(ChannelFlowArn=flow)["ChannelFlow"]
    assert (described["Name"], [_step(p) for p in described["Processors"]]) == (
        renamed, [("scrubber", 1, "CONTINUE", fn_arn, "ASYNC")]
    ), f"DescribeChannelFlow disagrees with the listing after the update: {described!r}"

    messaging.delete_channel_flow(ChannelFlowArn=flow)
    deleted.append(flow)
    gone = _converge(messaging, instance, lambda f: flow not in f,
                     "ListChannelFlows kept listing the deleted flow")
    assert gone == {}, f"the AppInstance still lists {len(gone)} flow(s) after the delete"
    # Only the leading clause of the refusal, which states the denial, is graded.
    code, message = _refusal(lambda: messaging.describe_channel_flow(ChannelFlowArn=flow))
    got = (code, message[:len(_DENIED)])
    assert got == ("ForbiddenException", _DENIED), (
        f"DescribeChannelFlow on the deleted flow answered {(code, message)!r}"
    )
    # The same update that succeeded before the delete is now refused the same way.
    code, message = _refusal(lambda: messaging.update_channel_flow(
        ChannelFlowArn=flow, Name=renamed, Processors=scrubber))
    got = (code, message[:len(_DENIED)])
    assert got == ("ForbiddenException", _DENIED), (
        f"UpdateChannelFlow on the deleted flow answered {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
