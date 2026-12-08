"""usage-plan-key-inherits-its-plan-tag-for-abac-untagged-plan-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "usage-plan-key-inherits-its-plan-tag-for-abac-untagged-plan-denied"
GROUP = "tag-based-access"
SERVICES = ["apigateway", "iam"]

_TAG_KEY = "sim2real-tier"
_SESSION = "plan-key-reader"
_POLICY = "read-keys-of-tagged-plans"
_IAM_WAIT_S = 90.0
# A new role or session is refused with these until IAM and STS have propagated it.
_NOT_YET = {"AccessDenied", "AccessDeniedException", "UnrecognizedClientException"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises once every endpoint knows the new session."""
    delay = 1.0
    for _ in range(10):
        try:
            result = fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "UnrecognizedClientException":
                return code, exc.response["Error"].get("Message", "")
        else:
            raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("the new session was still unrecognized after 10 attempts")


def _until_allowed(fn, what: str):
    """Call ``fn`` until a new role, session or tag grant is in effect, within a bounded wait."""
    deadline = time.monotonic() + _IAM_WAIT_S
    delay = 1.0
    for _ in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET:
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"{what} still refused after {_IAM_WAIT_S:.0f}s: {exc}")
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"{what} still refused after 10 attempts")


def _plan(ag, ctx, label: str, plan_tags: dict) -> str:
    name = ctx.unique_name(f"sim2real-upk-{label}-")
    plan_id = ag.create_usage_plan(name=name, tags={"sim2real": CHECK, **plan_tags})["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_usage_plan(usagePlanId=plan_id),
                             "NotFoundException"))
    return plan_id


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A usage plan key carries no tags of its own, yet an aws:ResourceTag grant on keys is decided
    by its usage plan's tags: a key under the tagged plan is readable, one under an untagged plan
    is denied until that plan gets the tag.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-tagging-supported-resources.html
    """
    ag = ctx.client("apigateway")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    tier = ctx.unique_name("gold-")

    key = ag.create_api_key(name=ctx.unique_name("sim2real-upk-key-"), enabled=True,
                            tags={"sim2real": CHECK})
    key_id = key["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_api_key(apiKey=key_id), "NotFoundException"))

    tagged = _plan(ag, ctx, "tagged", {_TAG_KEY: tier})
    plain = _plan(ag, ctx, "plain", {})
    for plan_id in (tagged, plain):
        ag.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")
        ctx.on_cleanup(_teardown(
            lambda p=plan_id: ag.delete_usage_plan_key(usagePlanId=p, keyId=key_id),
            "NotFoundException"))

    role = ctx.unique_name("sim2real-upk-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "apigateway:GET",
        "Resource": f"arn:aws:apigateway:{ctx.region}::/usageplans/*/keys/*",
        "Condition": {"StringEquals": {f"aws:ResourceTag/{_TAG_KEY}": tier}}}]}
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY),
                             "NoSuchEntity"))

    c = _until_allowed(lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION),
                       "AssumeRole of the new role")["Credentials"]
    reader = ctx.client("apigateway", creds={
        "aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"]})

    got = _until_allowed(lambda: reader.get_usage_plan_key(usagePlanId=tagged, keyId=key_id),
                         "GetUsagePlanKey under the tagged plan")
    assert got["id"] == key_id and got["type"] == "API_KEY", (
        f"the key read under the tagged plan came back as {got.get('id')!r}/{got.get('type')!r}")

    code, message = _refusal(lambda: reader.get_usage_plan_key(usagePlanId=plain, keyId=key_id))
    assert code == "AccessDeniedException", (
        f"reading the key under the untagged plan gave code {code!r}: {message!r}")
    assert (message.startswith("User: arn:aws:sts::")
            and " is not authorized to perform: apigateway:GET on resource: arn:aws:apigateway:"
            in message
            and message.endswith(
                " because no identity-based policy allows the apigateway:GET action")), (
        f"reading the key under the untagged plan was refused with {message!r}")

    still = ag.get_usage_plan_key(usagePlanId=plain, keyId=key_id)
    assert still["id"] == key_id, f"the key under the untagged plan is gone: {still!r}"

    ag.tag_resource(resourceArn=f"arn:aws:apigateway:{ctx.region}::/usageplans/{plain}",
                    tags={_TAG_KEY: tier})
    now = _until_allowed(lambda: reader.get_usage_plan_key(usagePlanId=plain, keyId=key_id),
                         "GetUsagePlanKey after tagging its plan")
    assert now["id"] == key_id, f"after tagging its plan the key read as {now.get('id')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
