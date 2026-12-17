"""ec2-only-tag-characters-copied-to-a-rest-api-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2-only-tag-characters-copied-to-a-rest-api-rejected"
GROUP = "tagging"
SERVICES = ["apigateway", "ec2"]

# Letters, digits, a space and every symbol the cross-service tag rule lists.
_PORTABLE = ("team", "Ops 7 +-=._:/@")
# Characters EC2 stores but the cross-service rule leaves out.
_EC2_ONLY = ("team", "Ops#7!")


def _teardown(undo, *not_found: str):
    """Wrap ``undo`` for ctx.on_cleanup: only the named not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, *, budget_s: float, what: str):
    """Re-read until the predicate holds; start at 2 s between reads and fail with the last read."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _paced(fn, attempts: int = 10):
    """Retry ``fn`` with a growing pause while API Gateway answers its per-account pacing code."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(4.0 * (attempt + 1), 35.0))
    raise AssertionError("unreachable")


def _error(fn) -> tuple[str, str]:
    """Return the refusal as (code, message); a call that goes through is itself a failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _api_ids_named(apigw, name: str) -> list[str]:
    pages = apigw.get_paginator("get_rest_apis").paginate()
    return [a["id"] for p in pages for a in p["items"] if a["name"] == name]


def _vpc_tags(ec2, vpc_id: str) -> dict:
    found = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0].get("Tags", [])
    return {t["Key"]: t["Value"] for t in found}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """EC2 stores tag values with characters outside the cross-service set, and API Gateway refuses
    the same value on a REST API while it takes a value made only of the portable characters.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/Using_Tags.html
    """
    ec2 = ctx.client("ec2")
    apigw = ctx.client("apigateway")

    vpc_id = ec2.create_vpc(CidrBlock="10.43.0.0/16", TagSpecifications=[{
        "ResourceType": "vpc",
        "Tags": [{"Key": "sim2real", "Value": CHECK},
                 {"Key": _EC2_ONLY[0], "Value": _EC2_ONLY[1]}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{17}", vpc_id), f"CreateVpc returned an id of {len(vpc_id)} chars"
    stored = _until(lambda: _vpc_tags(ec2, vpc_id), lambda t: _EC2_ONLY[0] in t,
                    budget_s=60.0, what="the VPC's tags")
    assert stored[_EC2_ONLY[0]] == _EC2_ONLY[1], f"EC2 stored the value as {stored[_EC2_ONLY[0]]!r}"

    # The value is copied as EC2 reads it back, the way a customer propagates tags.
    copied = {_EC2_ONLY[0]: stored[_EC2_ONLY[0]], "sim2real": CHECK}
    refused_name = ctx.unique_name("sim2real-xsvc-tagbad-")

    def attempt():
        made = _paced(lambda: apigw.create_rest_api(
            name=refused_name, endpointConfiguration={"types": ["REGIONAL"]}, tags=copied))
        ctx.on_cleanup(_teardown(lambda: _paced(lambda: apigw.delete_rest_api(restApiId=made["id"])),
                                 "NotFoundException"))
        return made

    refused = _error(attempt)
    expected = ("BadRequestException",
                "Invalid tag key/value. Valid characters are letters, numbers, spaces, and the "
                "following: _ . : / = + - @. Tag key can be up to 128 characters. Tag value can "
                "be up to 256 characters.")
    assert refused == expected, f"CreateRestApi with the EC2 value answered {refused!r}, expected {expected!r}"
    assert _api_ids_named(apigw, refused_name) == [], "the refused CreateRestApi still made an API"

    ec2.create_tags(Resources=[vpc_id], Tags=[{"Key": _PORTABLE[0], "Value": _PORTABLE[1]}])
    portable = _until(lambda: _vpc_tags(ec2, vpc_id), lambda t: t.get(_PORTABLE[0]) == _PORTABLE[1],
                      budget_s=60.0, what="the portable value on the VPC")
    name = ctx.unique_name("sim2real-xsvc-tagok-")
    api_id = _paced(lambda: apigw.create_rest_api(
        name=name, endpointConfiguration={"types": ["REGIONAL"]},
        tags={_PORTABLE[0]: portable[_PORTABLE[0]], "sim2real": CHECK}))["id"]
    ctx.on_cleanup(_teardown(lambda: _paced(lambda: apigw.delete_rest_api(restApiId=api_id)),
                             "NotFoundException"))
    assert _api_ids_named(apigw, name) == [api_id], "GetRestApis does not list the accepted API once"
    read = apigw.get_rest_api(restApiId=api_id).get("tags", {})
    assert read.get(_PORTABLE[0]) == _PORTABLE[1], (
        f"the REST API reads its copied tag back as {read.get(_PORTABLE[0])!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
