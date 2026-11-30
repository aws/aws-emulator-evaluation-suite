"""lambda-list-functions-in-a-not-opted-in-region-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-list-functions-in-a-not-opted-in-region-rejected"
GROUP = "function-inventory-region-sweep"
SERVICES = ["ec2", "iam", "lambda"]

_TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", "def handler(event, context):\n    return 'ok'\n")
    return buf.getvalue()


def _gone_ok(fn, code: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListFunctions in a Region the account has not opted in to is refused with
    UnrecognizedClientException; in the account's own Region it lists the function the check made.
    """
    ec2 = ctx.client("ec2")
    blocked = sorted(r["RegionName"] for r in ec2.describe_regions(
        AllRegions=True, Filters=[{"Name": "opt-in-status", "Values": ["not-opted-in"]}])["Regions"])
    assert blocked and ctx.region not in blocked, f"not-opted-in Regions were {blocked!r}"

    iam, lam = ctx.client("iam"), ctx.client("lambda")
    name = ctx.unique_name("sim2real-lam-optin-")
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                           Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(lambda r=name: _gone_ok(lambda: iam.delete_role(RoleName=r), "NoSuchEntity"))

    # A new role is not yet assumable by Lambda; CreateFunction says so until IAM propagates.
    deadline = time.monotonic() + 50
    while True:
        try:
            fn_arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role, Handler="index.handler",
                Code={"ZipFile": _package()}, Tags={"sim2real": name})["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    ctx.on_cleanup(lambda f=name: _gone_ok(lambda: lam.delete_function(FunctionName=f),
                                           "ResourceNotFoundException"))
    assert fn_arn == f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{name}", (
        f"CreateFunction returned {fn_arn!r}")
    home = [f["FunctionArn"] for p in lam.get_paginator("list_functions").paginate() for f in p["Functions"]]
    assert fn_arn in home, f"ListFunctions in {ctx.region} omits the new function among {len(home)}"

    try:
        reply = ctx.client("lambda", region=blocked[0]).list_functions()
    except ClientError as exc:
        why = exc.response["Error"]
    else:
        raise AssertionError(f"ListFunctions in the not-opted-in Region {blocked[0]!r} answered {reply!r}")
    assert why["Code"] == "UnrecognizedClientException", f"{blocked[0]!r} refused with {why['Code']!r}"
    assert why["Message"] == "The security token included in the request is invalid.", (
        f"the refusal message was {why['Message']!r}")

    state = lam.get_function(FunctionName=name)["Configuration"]["FunctionArn"]
    assert state == fn_arn, f"GetFunction at home after the refusal returned {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
