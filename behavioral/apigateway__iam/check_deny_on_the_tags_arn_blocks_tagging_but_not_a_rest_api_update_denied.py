"""deny-on-the-tags-arn-blocks-tagging-but-not-a-rest-api-update-denied."""
from __future__ import annotations

import json
import time
from urllib.parse import quote

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deny-on-the-tags-arn-blocks-tagging-but-not-a-rest-api-update-denied"
GROUP = "tag-authorization"
SERVICES = ["apigateway", "iam"]

_POLICY_NAME = "manage-own-api"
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
    """Run ``fn`` until IAM has propagated the role, its session and its current policy."""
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


def _until_tags(ag, arn, want: dict, attempts: int = 10):
    """The resource's tags once they include ``want``; raises with the last read if they never do."""
    seen = {}
    for _ in range(attempts):
        seen = ag.get_tags(resourceArn=arn).get("tags", {})
        if all(seen.get(k) == v for k, v in want.items()):
            return seen
        time.sleep(2)
    raise AssertionError(f"tags never came to include {want!r}; last read {seen!r}")


def _policy(region, api_id, deny_tags: bool):
    """Full apigateway access to one REST API and the tags resource, optionally denying /tags*."""
    statements = [{
        "Effect": "Allow",
        "Action": "apigateway:*",
        "Resource": [
            f"arn:aws:apigateway:{region}::/restapis/{api_id}",
            f"arn:aws:apigateway:{region}::/restapis/{api_id}/*",
            f"arn:aws:apigateway:{region}::/tags/*",
        ],
    }]
    if deny_tags:
        statements.append({
            "Effect": "Deny",
            "Action": "apigateway:*",
            "Resource": "arn:aws:apigateway:*::/tags*",
        })
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An identity-policy deny on arn:aws:apigateway:*::/tags* refuses TagResource and
    UntagResource on a REST API while an update of that API stays allowed, and lifting
    the deny lets the same tagging call through.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-tagging-iam-policy.html
    """
    ag = ctx.client("apigateway")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-tagdeny-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    api_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}"

    role = ctx.unique_name("sim2real-xsvc-tagdeny-")[:64]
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
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY_NAME,
                        PolicyDocument=_policy(ctx.region, api_id, deny_tags=True))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY_NAME), "NoSuchEntity"))

    session = "tagdeny-session"
    creds = _until_allowed(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
    )
    scoped = ctx.client("apigateway", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    principal = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{session}"

    _until_allowed(lambda: scoped.update_rest_api(
        restApiId=api_id,
        patchOperations=[{"op": "replace", "path": "/description", "value": "updated-by-role"}],
    ))
    description = ag.get_rest_api(restApiId=api_id).get("description")
    assert description == "updated-by-role", (
        f"the allowed update did not land: description is {description!r}"
    )

    tags_resource = f"arn:aws:apigateway:{ctx.region}::/tags/{quote(api_arn, safe='')}"
    got = _refusal(lambda: scoped.tag_resource(resourceArn=api_arn, tags={"cost-centre": "ops"}))
    expected = (
        "AccessDeniedException",
        f"User: {principal} is not authorized to perform: apigateway:PUT on resource: "
        f"{tags_resource} with an explicit deny in an identity-based policy",
    )
    assert got == expected, f"TagResource under the deny: expected {expected!r}, got {got!r}"

    got = _refusal(lambda: scoped.untag_resource(resourceArn=api_arn, tagKeys=["sim2real"]))
    expected = (
        "AccessDeniedException",
        f"User: {principal} is not authorized to perform: apigateway:DELETE on resource: "
        f"{tags_resource} with an explicit deny in an identity-based policy",
    )
    assert got == expected, f"UntagResource under the deny: expected {expected!r}, got {got!r}"

    current = ag.get_tags(resourceArn=api_arn).get("tags", {})
    assert current == {"sim2real": CHECK}, (
        f"refused tag calls changed the API's tags: {current!r}"
    )

    iam.put_role_policy(RoleName=role, PolicyName=_POLICY_NAME,
                        PolicyDocument=_policy(ctx.region, api_id, deny_tags=False))
    _until_allowed(lambda: scoped.tag_resource(resourceArn=api_arn, tags={"cost-centre": "ops"}))
    final = _until_tags(ag, api_arn, {"cost-centre": "ops", "sim2real": CHECK})
    assert final == {"cost-centre": "ops", "sim2real": CHECK}, (
        f"after the deny was lifted the API's tags are {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
