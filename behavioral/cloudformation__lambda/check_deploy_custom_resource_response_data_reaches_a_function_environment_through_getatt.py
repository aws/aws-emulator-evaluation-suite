"""deploy-custom-resource-response-data-reaches-a-function-environment-through-getatt."""

from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-custom-resource-response-data-reaches-a-function-environment-through-getatt"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_PROVIDER_SOURCE = """\
import hashlib
import json
import urllib.request


def _reply(event, status, data):
    body = json.dumps({
        "Status": status,
        "Reason": "provider finished",
        "PhysicalResourceId": event.get("PhysicalResourceId") or "seeded-" + event["RequestId"][:12],
        "StackId": event["StackId"],
        "RequestId": event["RequestId"],
        "LogicalResourceId": event["LogicalResourceId"],
        "Data": data,
    }).encode()
    put = urllib.request.Request(
        event["ResponseURL"], data=body, method="PUT", headers={"Content-Type": ""}
    )
    urllib.request.urlopen(put, timeout=20).read()


def handler(event, context):
    status, data = "SUCCESS", {}
    try:
        if event["RequestType"] in ("Create", "Update"):
            seed = event["ResourceProperties"]["Seed"]
            data = {"Digest": hashlib.sha256(seed.encode()).hexdigest(), "Reversed": seed[::-1]}
    except Exception:
        status = "FAILED"
    _reply(event, status, data)
"""

_READER_SOURCE = """\
import os


def handler(event, context):
    return {"digest": os.environ.get("SEED_DIGEST")}
"""


def _teardown(undo, *gone_codes: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _wait_budget(ctx, floor_s: float = 60.0) -> float:
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 900.0) - 120.0)


def _settled_status(cfn, stack_id: str, budget_s: float) -> str:
    """Poll a stack until its status no longer ends in _IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id: str, budget_s: float = 300.0) -> None:
    """Delete a stack by id and wait for DELETE_COMPLETE; DELETE_FAILED raises."""
    cfn.delete_stack(StackName=stack_id)
    status = _settled_status(cfn, stack_id, budget_s)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended in {status!r}, expected DELETE_COMPLETE")


def _reap_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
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
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s:.0f}s")
            time.sleep(2)


def _template(provider: str, reader: str, seed: str) -> str:
    function_role = {"Fn::GetAtt": ["FunctionRole", "Arn"]}
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "FunctionRole": {
                    "Type": "AWS::IAM::Role",
                    "Properties": {
                        "AssumeRolePolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": {"Service": "lambda.amazonaws.com"},
                                    "Action": "sts:AssumeRole",
                                }
                            ],
                        },
                    },
                },
                "Provider": {
                    "Type": "AWS::Lambda::Function",
                    "Properties": {
                        "FunctionName": provider,
                        "Runtime": "python3.13",
                        "Handler": "index.handler",
                        "Role": function_role,
                        "Timeout": 30,
                        "Code": {"ZipFile": _PROVIDER_SOURCE},
                    },
                },
                "Seeded": {
                    "Type": "AWS::CloudFormation::CustomResource",
                    "Properties": {
                        "ServiceToken": {"Fn::GetAtt": ["Provider", "Arn"]},
                        "ServiceTimeout": 120,
                        "Seed": seed,
                    },
                },
                "Reader": {
                    "Type": "AWS::Lambda::Function",
                    "Properties": {
                        "FunctionName": reader,
                        "Runtime": "python3.13",
                        "Handler": "index.handler",
                        "Role": function_role,
                        "Timeout": 10,
                        "Code": {"ZipFile": _READER_SOURCE},
                        "Environment": {
                            "Variables": {"SEED_DIGEST": {"Fn::GetAtt": ["Seeded", "Digest"]}}
                        },
                    },
                },
            },
            "Outputs": {"ReversedSeed": {"Value": {"Fn::GetAtt": ["Seeded", "Reversed"]}}},
        }
    )


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "dp:api",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """Values a Lambda-backed custom resource returns in Data become its Fn::GetAtt attributes:
    one feeds another function's environment, which that function returns when invoked.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/walkthrough-lambda-backed-custom-resources.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    stack = ctx.unique_name("sim2real-xsvc-crdata-")
    provider = f"{stack}-provider"
    reader = f"{stack}-reader"
    seed = ctx.unique_name("seed-")
    want_digest = hashlib.sha256(seed.encode()).hexdigest()

    for fn in (provider, reader):
        ctx.on_cleanup(lambda name=fn: _reap_log_group(logs, f"/aws/lambda/{name}"))

    stack_id = cfn.create_stack(
        StackName=stack,
        TemplateBody=_template(provider, reader, seed),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(_teardown(lambda sid=stack_id: _remove_stack(cfn, sid), "ValidationError"))

    status = _settled_status(cfn, stack_id, _wait_budget(ctx))
    assert status == "CREATE_COMPLETE", f"stack ended in {status!r}, expected CREATE_COMPLETE"

    outputs = {
        o["OutputKey"]: o["OutputValue"]
        for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])
    }
    assert outputs.get("ReversedSeed") == seed[::-1], (
        f"GetAtt Seeded.Reversed output was {outputs.get('ReversedSeed')!r}, "
        f"expected the provider's reversed seed {seed[::-1]!r}"
    )

    reader_id = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Reader")[
        "StackResourceDetail"
    ]["PhysicalResourceId"]
    assert reader_id == reader, f"Reader physical id was {reader_id!r}, expected {reader!r}"

    env = lam.get_function_configuration(FunctionName=reader)["Environment"]["Variables"]
    assert env.get("SEED_DIGEST") == want_digest, (
        f"Lambda stored SEED_DIGEST={env.get('SEED_DIGEST')!r}, expected sha256 of the seed "
        f"{want_digest!r}"
    )

    answer = lam.invoke(FunctionName=reader, Payload=b"{}")
    assert "FunctionError" not in answer, f"reader raised: {answer['Payload'].read()!r}"
    returned = json.loads(answer["Payload"].read())
    assert returned == {"digest": want_digest}, (
        f"invoked reader returned {returned!r}, expected {{'digest': {want_digest!r}}}"
    )

    _remove_stack(cfn, stack_id, _wait_budget(ctx))
    for fn in (provider, reader):
        try:
            lam.get_function(FunctionName=fn)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        else:
            raise AssertionError(f"function {fn!r} still exists after the stack was deleted")
        arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
        assert got == ("ResourceNotFoundException", f"Function not found: {arn}"), (
            f"GetFunction after stack delete returned {got!r}, expected ResourceNotFoundException"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
