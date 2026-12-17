"""invoke-web-search-grant-for-other-region-denied-wildcard-region-allowed."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-web-search-grant-for-other-region-denied-wildcard-region-allowed"
GROUP = "error-semantics"
SERVICES = ["bedrock-agentcore", "iam"]

_TOOL_ID = "web-search.v1"
_QUERY = "AWS Lambda function concurrency explained"
_SESSION = "region-scope-caller"
# Regions the web search tool is documented in; the grant names one that is not the call's.
_TOOL_REGIONS = ("us-east-1", "us-east-2", "us-west-2", "eu-west-1", "ap-northeast-1")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop(fn, *gone: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone:
            raise


def _policy(role_arn: str, tool_arn: str) -> str:
    """One document: a search grant on tool_arn beside a probe the role can use at once."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "iam:ListRolePolicies", "Resource": role_arn},
            {"Effect": "Allow", "Action": "bedrock-agentcore:InvokeWebSearch",
             "Resource": tool_arn},
        ],
    })


def _assume(ctx, role_arn: str) -> dict:
    """Assume role_arn, retrying while the new trust policy propagates."""
    sts = ctx.client("sts")
    last = None
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            return {
                "aws_access_key_id": c["AccessKeyId"],
                "aws_secret_access_key": c["SecretAccessKey"],
                "aws_session_token": c["SessionToken"],
            }
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            last = exc.response["Error"]["Code"]
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"the new role could not be assumed after 10 attempts: {last}")


def _until_allowed(fn, what: str):
    """fn() once IAM lets it through; AccessDenied is waited out with bounded backoff."""
    last = None
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "AccessDeniedException"):
                raise
            last = exc.response["Error"].get("Message", "")
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"{what} stayed denied after 10 attempts: {last!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A grant of InvokeWebSearch on the tool ARN of another Region does not authorize a search
    here, while the same grant with the Region code replaced by * does.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/web-search-api-get-started.html
    """
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    other_region = next(r for r in _TOOL_REGIONS if r != ctx.region)
    other_arn = f"arn:{partition}:bedrock-agentcore:{other_region}:aws:tool/{_TOOL_ID}"
    any_region_arn = f"arn:{partition}:bedrock-agentcore:*:aws:tool/{_TOOL_ID}"

    role_name = ctx.unique_name("sim2real-xsvc-wsregion-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="scoped",
                        PolicyDocument=_policy(role_arn, other_arn))
    ctx.on_cleanup(lambda: _drop(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="scoped"), "NoSuchEntity"))

    caller = _assume(ctx, role_arn)
    as_role_iam = ctx.client("iam", creds=caller)
    as_role = ctx.client("bedrock-agentcore", creds=caller)

    def search():
        return as_role.invoke_web_search(webSearchId=_TOOL_ID, searchQuery=_QUERY, maxResults=2)

    # The probe statement shares the document with the scoped grant, so once it answers the
    # grant is in effect too and the refusal below is the Region mismatch, not propagation.
    listed = _until_allowed(lambda: as_role_iam.list_role_policies(RoleName=role_name),
                            "ListRolePolicies under the scoped document")
    assert listed["PolicyNames"] == ["scoped"], f"inline policies were {listed['PolicyNames']!r}"

    code, message = _refusal(search)
    assert (code, message) == ("AccessDeniedException", "the request is not authorized"), (
        f"a grant naming {other_region} should not authorize a search in this Region; "
        f"got {code!r} {message!r}"
    )

    iam.put_role_policy(RoleName=role_name, PolicyName="scoped",
                        PolicyDocument=_policy(role_arn, any_region_arn))
    stored = iam.get_role_policy(RoleName=role_name, PolicyName="scoped")["PolicyDocument"]
    resources = [s["Resource"] for s in stored["Statement"]]
    assert any_region_arn in resources, f"the stored document names {resources!r}"

    granted = _until_allowed(search, "InvokeWebSearch under the any-Region grant")
    results = granted["results"]
    assert 1 <= len(results) <= 2, f"expected 1 or 2 results under maxResults=2, got {len(results)}"
    assert all(r.get("text") for r in results), (
        f"every result carries a text extract; got keys {[sorted(r) for r in results]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
