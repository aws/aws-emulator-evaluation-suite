"""rest-api-tag-inherited-by-its-resources-triggers-a-tag-conditioned-deny-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-tag-inherited-by-its-resources-triggers-a-tag-conditioned-deny-denied"
GROUP = "tag-authorization"
SERVICES = ["apigateway", "iam"]

_TAG_KEY = "Environment"
_SETTLE_CODES = ("AccessDenied", "AccessDeniedException", "UnrecognizedClientException")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_allowed(fn, attempts: int = 10):
    """Run ``fn`` until IAM has propagated the role, its session or a changed resource tag."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _SETTLE_CODES or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _api(ctx, ag, environment):
    """A REST API tagged with ``environment``; returns (api id, root resource id)."""
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-abac-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK, _TAG_KEY: environment},
    )["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: ag.delete_rest_api(restApiId=a), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    return api_id, root


def _paths(ag, api_id):
    return {r["path"] for page in ag.get_paginator("get_resources").paginate(restApiId=api_id)
            for r in page["items"]}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A REST API's tag is inherited by its Resource children for aws:ResourceTag, so a deny
    conditioned on Environment=prod refuses CreateResource under the prod API, not under a
    dev twin, and stops refusing once the tag is removed from the API.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-tagging-supported-resources.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-tagging-iam-policy.html
    """
    ag = ctx.client("apigateway")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    prod_api, prod_root = _api(ctx, ag, "prod")
    dev_api, dev_root = _api(ctx, ag, "dev")

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "apigateway:*",
                "Resource": [
                    f"arn:aws:apigateway:{ctx.region}::/restapis/{api}/*"
                    for api in (prod_api, dev_api)
                ],
            },
            {
                "Effect": "Deny",
                "Action": "apigateway:*",
                "Resource": "*",
                "Condition": {"StringEquals": {f"aws:ResourceTag/{_TAG_KEY}": "prod"}},
            },
        ],
    }
    role = ctx.unique_name("sim2real-xsvc-abac-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="abac", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="abac"), "NoSuchEntity"))
    session = "abac-session"
    creds = _until_allowed(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
    )
    scoped = ctx.client("apigateway", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    principal = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{session}"

    _until_allowed(lambda: scoped.create_resource(
        restApiId=dev_api, parentId=dev_root, pathPart="orders"))
    assert "/orders" in _paths(ag, dev_api), (
        f"the allowed create under the dev API left paths {sorted(_paths(ag, dev_api))!r}"
    )

    got = _refusal(lambda: scoped.create_resource(
        restApiId=prod_api, parentId=prod_root, pathPart="orders"))
    expected = (
        "AccessDeniedException",
        f"User: {principal} is not authorized to perform: apigateway:POST on resource: "
        f"arn:aws:apigateway:{ctx.region}::/restapis/{prod_api}/resources/{prod_root} "
        "with an explicit deny in an identity-based policy",
    )
    assert got == expected, f"CreateResource under the prod API: expected {expected!r}, got {got!r}"
    paths = _paths(ag, prod_api)
    assert paths == {"/"}, f"the refused create changed the prod API's paths: {sorted(paths)!r}"

    ag.untag_resource(resourceArn=f"arn:aws:apigateway:{ctx.region}::/restapis/{prod_api}",
                      tagKeys=[_TAG_KEY])
    _until_allowed(lambda: scoped.create_resource(
        restApiId=prod_api, parentId=prod_root, pathPart="orders"))
    paths = _paths(ag, prod_api)
    assert paths == {"/", "/orders"}, (
        f"after the tag was removed the API's paths are {sorted(paths)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
