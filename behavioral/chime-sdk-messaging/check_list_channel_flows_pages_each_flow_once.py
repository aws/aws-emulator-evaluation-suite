"""list-channel-flows-pages-each-flow-once."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channel-flows-pages-each-flow-once"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Amazon Chime SDK messaging is served in us-east-1 and not in us-west-2; a processor Lambda must
# sit in the Region of the AppInstance.
_REGION = "us-east-1"
_FLOWS = 3


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str) -> None:
    """Delete the function's log group until three reads in a row find it gone."""
    deadline = time.monotonic() + 30
    clean = 0
    while clean < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing after deletes")
            time.sleep(2)


def _processor_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("handler.py", "def handle(event, context):\n    return None\n")
    return buf.getvalue()


def _processor(ctx, iam, lam, logs) -> str:
    """A Lambda the messaging service may invoke from this account only; returns its ARN."""
    role_name = ctx.unique_name("sim2real-flowpage-role-")
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-flowpage-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    # A new role is not assumable by Lambda until IAM has propagated it.
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role, Handler="handler.handle",
                Code={"ZipFile": _processor_zip()}, Timeout=3, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.add_permission(
        FunctionName=fn, StatementId="chime-messaging-processor", Action="lambda:InvokeFunction",
        Principal="messaging.chime.amazonaws.com", SourceAccount=ctx.account,
    )
    return arn


def _shaped(arn: str, pattern: str, what: str) -> None:
    assert re.fullmatch(pattern, arn), f"the {what} ARN does not have its documented form: {arn!r}"


def _pages(messaging, instance) -> list[list[str]]:
    """Each page's flow ARNs, following NextToken until a page carries none."""
    pages, token = [], None
    for _ in range(_FLOWS + 3):
        page = messaging.list_channel_flows(
            AppInstanceArn=instance, MaxResults=1, **({"NextToken": token} if token else {})
        )
        pages.append([f["ChannelFlowArn"] for f in page["ChannelFlows"]])
        token = page.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"ListChannelFlows still issued a NextToken after {len(pages)} pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListChannelFlows at one flow per page hands out a NextToken until the last page, which has
    none, and the pages together list every flow of the AppInstance exactly once."""
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)
    lam = ctx.client("lambda", region=_REGION)
    logs = ctx.client("logs", region=_REGION)
    iam = ctx.client("iam")

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-flowpage-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    _shaped(instance, rf"arn:aws:chime:{re.escape(_REGION)}:{re.escape(ctx.account)}"
            r":app-instance/[0-9a-f][0-9a-f-]*", "AppInstance")
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                             "NotFoundException"))
    function_arn = _processor(ctx, iam, lam, logs)

    flows = set()
    for n in range(_FLOWS):
        arn = messaging.create_channel_flow(
            AppInstanceArn=instance,
            Name=ctx.unique_name(f"sim2real-flowpage-{n}-"),
            ClientRequestToken=uuid.uuid4().hex,
            Processors=[{
                "Name": f"screen-{n}",
                "Configuration": {"Lambda": {"ResourceArn": function_arn,
                                             "InvocationType": "ASYNC"}},
                "ExecutionOrder": 1,
                "FallbackAction": "CONTINUE",
            }],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ChannelFlowArn"]
        _shaped(arn, rf"{re.escape(instance)}/channel-flow/[0-9a-f][0-9a-f-]*", "channel flow")
        ctx.on_cleanup(_teardown(lambda a=arn: messaging.delete_channel_flow(ChannelFlowArn=a),
                                 "NotFoundException"))
        flows.add(arn)

    pages = _pages(messaging, instance)
    for _ in range(15):
        if {a for p in pages for a in p} == flows:
            break
        time.sleep(2)
        pages = _pages(messaging, instance)

    listed = [a for p in pages for a in p]
    assert all(len(p) <= 1 for p in pages), (
        f"MaxResults=1 returned pages of sizes {[len(p) for p in pages]!r}"
    )
    assert len(listed) == len(set(listed)), (
        f"paging repeated a flow: {len(listed)} entries for {len(set(listed))} distinct flows"
    )
    assert set(listed) == flows, (
        f"paging listed {len(set(listed) & flows)} of the {len(flows)} flows created, "
        f"plus {len(set(listed) - flows)} other(s)"
    )
    assert len([p for p in pages if p]) == _FLOWS, (
        f"{_FLOWS} flows at one per page took page sizes {[len(p) for p in pages]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
