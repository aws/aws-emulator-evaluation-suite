"""list-channel-flows-unissued-next-token-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channel-flows-unissued-next-token-rejected"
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


def _flow_page(messaging, app_instance, token=None):
    """One ListChannelFlows page of size one: (flow arns, next token)."""
    page = messaging.list_channel_flows(
        AppInstanceArn=app_instance, MaxResults=1,
        **({"NextToken": token} if token is not None else {}),
    )
    return [f["ChannelFlowArn"] for f in page["ChannelFlows"]], page.get("NextToken")


@tags("plane:data", "axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:control")
def run(ctx) -> None:
    """ListChannelFlows pages an AppInstance's two flows through the NextToken it issued, refuses a
    token it never issued as tampered, and the issued token still reads the last page after it.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    app_instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-flows-ai-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=app_instance),
                             "NotFoundException"))

    fn_arn = _processor(ctx, app_instance)
    flows = {_create_flow(ctx, messaging, app_instance, fn_arn, label) for label in ("a", "b")}

    first, token = _flow_page(messaging, app_instance)
    assert len(first) == 1 and token, (
        f"a MaxResults=1 page of two flows held {len(first)} entries and "
        f"{'a' if token else 'no'} NextToken"
    )

    got = _refusal(lambda: _flow_page(messaging, app_instance, "unissued-" + "0" * 32))
    assert got == (
        "ValidationException",
        "Pagination token exception in operation 'ListChannelFlows': "
        "decoding error; possible tampering detected",
    ), f"an unissued NextToken drew {got!r}"

    second, last = _flow_page(messaging, app_instance, token)
    assert len(second) == 1 and last is None, (
        f"the issued token gave {len(second)} entries and "
        f"{'a further' if last else 'no'} NextToken; expected the last single entry"
    )
    assert set(first + second) == flows, (
        f"the two pages listed {len(set(first + second))} of the two flows the check created"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
