"""sam-change-set-template-body-one-byte-over-51200-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sam-change-set-template-body-one-byte-over-51200-rejected"
GROUP = "transform"
SERVICES = ["cloudformation"]

_LIMIT = 51200
_SRC = "def handler(event, context):\n    return 'ok'\n"


def _template(total_bytes: int) -> str:
    """A one-function SAM template padded through Metadata to exactly ``total_bytes`` bytes."""

    def build(pad: int) -> str:
        return json.dumps({
            "AWSTemplateFormatVersion": "2010-09-09",
            "Transform": "AWS::Serverless-2016-10-31",
            "Metadata": {"Notes": "n" * pad},
            "Resources": {
                "ExecRole": {"Type": "AWS::IAM::Role", "Properties": {
                    "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole"}]}}},
                "Worker": {"Type": "AWS::Serverless::Function", "Properties": {
                    "InlineCode": _SRC, "Handler": "index.handler", "Runtime": "python3.12",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]}}},
            },
        })

    body = build(total_bytes - len(build(0).encode()))
    assert len(body.encode()) == total_bytes, f"built {len(body.encode())} bytes"
    return body


def _budget(ctx, floor_s: float) -> float:
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - 60.0)


def _drop_stack(cf, stack_id: str, budget_s: float) -> None:
    """Delete the stack by id and poll until DELETE_COMPLETE; any other end raises."""
    deadline = time.monotonic() + budget_s
    cf.delete_stack(StackName=stack_id)
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack delete ended at {status!r}")
        time.sleep(2)


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateChangeSet takes a 51,200-byte SAM TemplateBody and refuses one of 51,201 bytes.

    The refused request creates no stack; the at-limit change set reaches CREATE_COMPLETE.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cloudformation-limits.html
    """
    cf = ctx.client("cloudformation")
    caps = ["CAPABILITY_IAM", "CAPABILITY_AUTO_EXPAND"]

    good = ctx.unique_name("sim2real-sambody-ok-")
    created = {}

    def _cleanup():
        if "id" in created:
            _drop_stack(cf, created["id"], _budget(ctx, 120.0))

    ctx.on_cleanup(_cleanup)
    resp = cf.create_change_set(
        StackName=good, ChangeSetName="sim2real-create", ChangeSetType="CREATE",
        TemplateBody=_template(_LIMIT), Capabilities=caps,
        Tags=[{"Key": "sim2real", "Value": good}],
    )
    created["id"] = resp["StackId"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:stack/{good}/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        created["id"]), "StackId is not a stack ARN of this Region and account"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:changeSet/sim2real-create/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        resp["Id"]), "change set Id is not a change set ARN of this Region and account"
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        cs = cf.describe_change_set(ChangeSetName=resp["Id"])
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"at-limit change set still {cs['Status']!r}")
        time.sleep(2)
    assert cs["Status"] == "CREATE_COMPLETE", (
        f"the {_LIMIT}-byte change set ended {cs['Status']!r}: {cs.get('StatusReason')!r}"
    )

    bad = ctx.unique_name("sim2real-sambody-over-")
    over = _template(_LIMIT + 1)
    got = _refusal(lambda: cf.create_change_set(
        StackName=bad, ChangeSetName="sim2real-create", ChangeSetType="CREATE",
        TemplateBody=over, Capabilities=caps, Tags=[{"Key": "sim2real", "Value": bad}],
    ))
    want = ("ValidationError",
            # The echoed value is cut to its first 100 characters and its total length.
            f"1 validation error detected: Value '{over[:100]}...<{len(over)} chars total>' at "
            f"'templateBody' failed to satisfy "
            f"constraint: Member must have length less than or equal to {_LIMIT}")
    assert got == want, (
        f"refusal {got!r}, expected {want!r}"
    )

    got = _refusal(lambda: cf.describe_stacks(StackName=bad))
    want = ("ValidationError", f"Stack with id {bad} does not exist")
    assert got == want, f"the refused stack reads {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
