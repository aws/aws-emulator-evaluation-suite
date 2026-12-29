"""mediaconnect-input-without-managed-add-output-right-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mediaconnect-input-without-managed-add-output-right-rejected"
GROUP = "flow-input-permissions"
SERVICES = ["mediaconnect", "medialive"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "medialive.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
def _flow_access(*actions: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [f"mediaconnect:{a}" for a in actions],
                "Resource": "*",
            }
        ],
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _delete_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _input_state(ml, input_id: str) -> str:
    try:
        return ml.describe_input(InputId=input_id)["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "DELETED"
        raise


def _wait_input(ml, input_id: str, wanted: set, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        state = _input_state(ml, input_id)
        if state in wanted or time.monotonic() > deadline:
            return state
        time.sleep(2)


def _delete_input(ml, input_id: str) -> None:
    """Delete the input and wait until it reads DELETED, so its role outlives it."""
    if _input_state(ml, input_id) != "DELETED":
        try:
            ml.delete_input(InputId=input_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    state = _wait_input(ml, input_id, {"DELETED"}, 240.0)
    if state != "DELETED":
        raise AssertionError(f"input still {state!r} after 240 s of waiting for its delete")


def _managed_outputs(mc, flow_arn: str) -> dict:
    """The flow's outputs that carry a MediaLive input ARN, keyed by that ARN."""
    outputs = mc.describe_flow(FlowArn=flow_arn)["Flow"].get("Outputs", [])
    return {o["MediaLiveInputArn"]: o for o in outputs if o.get("MediaLiveInputArn")}


_ROLE_NOT_READY = {"BadRequestException", "ConflictException", "ForbiddenException"}


def _error(fn) -> tuple:
    """(Error.Code, Error.Message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _own_inputs(ml, name: str) -> list:
    pages = ml.get_paginator("list_inputs").paginate()
    return [i["Id"] for page in pages for i in page["Inputs"] if i["Name"] == name]


def _delete_named_inputs(ml, name: str) -> None:
    for input_id in _own_inputs(ml, name):
        _delete_input(ml, input_id)


def _create_input_with_retry(ml, ctx, **kwargs) -> dict:
    """CreateInput, retried while a new role's rights are not yet visible to MediaLive."""
    delay = 2.0
    for attempt in range(8):
        try:
            return ml.create_input(**kwargs)["Input"]
        except ClientError as exc:
            # until IAM has propagated a new role to MediaLive, it reads as untrusted or as
            # lacking one of its flow rights, each under its own code
            if exc.response["Error"]["Code"] not in _ROLE_NOT_READY or attempt == 7:
                raise
            if (ctx.time_left() or 900.0) < 120:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """MediaLive refuses a MEDIACONNECT input whose role lacks mediaconnect:ManagedAddOutput, and
    the flow gains no output; once the role holds that right the identical request succeeds.

    Reference: https://docs.aws.amazon.com/medialive/latest/ug/trusted-entity-requirements.html
    """
    iam = ctx.client("iam")
    mc = ctx.client("mediaconnect")
    ml = ctx.client("medialive")

    role_name = ctx.unique_name("sim2real-xsvc-mlflow-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role_name), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role_name}", (
        "the new role's ARN is not the IAM role ARN of this account naming it"
    )
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="flow-access",
        PolicyDocument=_flow_access("ManagedDescribeFlow", "ManagedRemoveOutput"),
    )

    flow_name = ctx.unique_name("sim2real-xsvc-flow-")
    flow_arn = mc.create_flow(
        Name=flow_name,
        Source={"Name": "contribution", "Protocol": "zixi-push", "WhitelistCidr": "203.0.113.0/24"},
        FlowTags={"sim2real": CHECK},
    )["Flow"]["FlowArn"]
    ctx.on_cleanup(_teardown(lambda: mc.delete_flow(FlowArn=flow_arn), "NotFoundException"))
    assert re.fullmatch(
        rf"arn:aws:mediaconnect:{ctx.region}:{ctx.account}:flow:1-[A-Za-z0-9]+-[0-9a-f]+:"
        rf"{re.escape(flow_name)}",
        flow_arn,
    ), "the new flow's ARN is not a MediaConnect flow ARN of this account naming it"

    input_name = ctx.unique_name("sim2real-xsvc-mlin-")
    request = {
        "Name": input_name,
        "Type": "MEDIACONNECT",
        "MediaConnectFlows": [{"FlowArn": flow_arn}],
        "RoleArn": role_arn,
        "Tags": {"sim2real": CHECK},
    }
    ctx.on_cleanup(lambda: _delete_named_inputs(ml, input_name))

    # until the role reaches MediaLive it reads as untrusted or as lacking ManagedRemoveOutput;
    # the refusal under test is the one that remains once it has propagated
    delay, code, message = 2.0, None, None
    for _attempt in range(8):
        code, message = _error(lambda: ml.create_input(**request))
        if code == "ConflictException" or (ctx.time_left() or 900.0) < 180:
            break
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    assert code == "ConflictException", f"an input whose role lacks ManagedAddOutput gave {code!r}"
    assert message == (
        f"{flow_arn} does not have the rights to ManagedAddOutput on your MediaConnect flows."
    ), f"the refusal for a role without ManagedAddOutput read {message!r}"

    assert _own_inputs(ml, input_name) == [], "the refused request still created an input"
    assert _managed_outputs(mc, flow_arn) == {}, "the refused request added an output to the flow"

    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="flow-access",
        PolicyDocument=_flow_access("ManagedDescribeFlow", "ManagedAddOutput", "ManagedRemoveOutput"),
    )
    created = _create_input_with_retry(ml, ctx, **request)
    input_id, input_arn = created["Id"], created["Arn"]
    ctx.on_cleanup(lambda: _delete_input(ml, input_id))
    assert re.fullmatch(r"[0-9]+", input_id), "the new input's id is not numeric"
    assert input_arn == f"arn:aws:medialive:{ctx.region}:{ctx.account}:input:{input_id}", (
        "the new input's ARN is not the MediaLive input ARN built from its id"
    )
    state = _wait_input(ml, input_id, {"DETACHED"}, _cap(ctx, 180.0))
    assert state == "DETACHED", f"the granted input settled at {state!r}, expected 'DETACHED'"
    deadline = time.monotonic() + _cap(ctx, 120.0)
    managed = _managed_outputs(mc, flow_arn)
    while input_arn not in managed and time.monotonic() < deadline:
        time.sleep(2)
        managed = _managed_outputs(mc, flow_arn)
    assert list(managed) == [input_arn], (
        f"once granted, the flow's MediaLive outputs name {len(managed)} input ARN(s), expected 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
