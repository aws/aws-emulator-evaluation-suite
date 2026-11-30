"""deploy-stack-system-tags-land-on-function-and-direct-aws-prefixed-tag-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stack-system-tags-land-on-function-and-direct-aws-prefixed-tag-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_SETTLE_S = 360.0
_OWN = {"Key": "sim2real", "Value": CHECK}
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _doc(fn_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "TagRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {"AssumeRolePolicyDocument": _TRUST, "Tags": [_OWN]},
            },
            "TaggedFn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["TagRole", "Arn"]},
                    "Code": {"ZipFile": "def handler(event, context):\n    return 'ok'\n"},
                    "Tags": [{"Key": "team", "Value": "ledger"}],
                },
            },
        },
    })


def _refused(op):
    """(code, message) from the refused call ``op``; an accepted call raises."""
    try:
        res = op()
    except ClientError as exc:
        e = exc.response["Error"]
        return e.get("Code"), e.get("Message")
    raise AssertionError(f"expected the tag write to be refused, it returned {res!r}")


def _until_settled(cfn, sid: str) -> dict:
    stop = time.monotonic() + _SETTLE_S
    while True:
        s = cfn.describe_stacks(StackName=sid)["Stacks"][0]
        if not s["StackStatus"].endswith("IN_PROGRESS"):
            return s
        if time.monotonic() > stop:
            raise AssertionError(f"stack never settled, last {s['StackStatus']!r}")
        time.sleep(3)


def _delete(cfn, box: dict) -> None:
    """Delete the stack unless already gone; anything but DELETE_COMPLETE raises."""
    sid = box.get("sid")
    if not sid:
        return
    if cfn.describe_stacks(StackName=sid)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=sid)
    s = _until_settled(cfn, sid)
    if s["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {s['StackStatus']!r}: {s.get('StackStatusReason')!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:deploy",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A stack-created function carries aws:cloudformation:stack-name, stack-id and logical-id
    beside its own and the stack's tags, and a direct write to that reserved prefix is refused.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-xsvc-systag-")
    stack_name = ctx.unique_name("sim2real-xsvc-systagstk-")
    box: dict = {}

    ctx.on_cleanup(lambda: _delete(cfn, box))
    box["sid"] = cfn.create_stack(
        StackName=stack_name, TemplateBody=_doc(fn_name), Capabilities=["CAPABILITY_IAM"], Tags=[_OWN]
    )["StackId"]
    s = _until_settled(cfn, box["sid"])
    assert s["StackStatus"] == "CREATE_COMPLETE", f"create ended {s['StackStatus']!r}: {s.get('StackStatusReason')!r}"

    arn = lam.get_function_configuration(FunctionName=fn_name)["FunctionArn"]
    want = {
        "aws:cloudformation:stack-name": stack_name,
        "aws:cloudformation:stack-id": box["sid"],
        "aws:cloudformation:logical-id": "TaggedFn",
        "sim2real": CHECK,
        "team": "ledger",
    }
    have = lam.list_tags(Resource=arn)["Tags"]
    assert have == want, f"ListTags on the stack's function returned {have!r}, expected {want!r}"

    # Positive control: an ordinary key is writable on the same function.
    lam.tag_resource(Resource=arn, Tags={"cost-centre": "blue"})
    added = lam.list_tags(Resource=arn)["Tags"]
    assert added == {**want, "cost-centre": "blue"}, f"after tagging cost-centre ListTags returned {added!r}"

    got = _refused(lambda: lam.tag_resource(Resource=arn, Tags={"aws:cloudformation:logical-id": "Other"}))
    expect = (
        "InvalidParameterValueException",
        'One or more of your tags had a problem, please ensure none of your tag names start with "aws:", '
        "none are empty, and there are no duplicate tags",
    )
    assert got == expect, f"writing a reserved aws: key answered {got!r}, expected {expect!r}"
    kept = lam.list_tags(Resource=arn)["Tags"]
    assert kept.get("aws:cloudformation:logical-id") == "TaggedFn" and kept == added, (
        f"the refused write changed the tags to {kept!r}"
    )

    cfn.delete_stack(StackName=box["sid"])
    end = _until_settled(cfn, box["sid"])
    assert end["StackStatus"] == "DELETE_COMPLETE", f"delete ended {end['StackStatus']!r}"
    gone = _refused(lambda: lam.get_function(FunctionName=fn_name))
    assert gone == (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}",
    ), f"GetFunction after the stack delete answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
