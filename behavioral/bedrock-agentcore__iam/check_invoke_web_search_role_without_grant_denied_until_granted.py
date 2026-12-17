"""invoke-web-search-role-without-grant-denied-until-granted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-web-search-role-without-grant-denied-until-granted"
GROUP = "error-semantics"
SERVICES = ["bedrock-agentcore", "iam"]

_TOOL_ID = "web-search.v1"
_QUERY = "Amazon S3 storage classes overview"
_SESSION = "web-search-caller"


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


def _make_caller_role(ctx, iam, partition: str) -> tuple[str, str]:
    """A role this account may assume, allowed only to list its own inline policies."""
    name = ctx.unique_name("sim2real-xsvc-wsgrant-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    probe = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iam:ListRolePolicies", "Resource": arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="probe", PolicyDocument=json.dumps(probe))
    ctx.on_cleanup(lambda: _drop(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="probe"), "NoSuchEntity"))
    return name, arn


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
    """InvokeWebSearch is authorized by IAM: a role with no grant is refused AccessDeniedException,
    and the identical search succeeds once an identity policy allows it on the managed tool ARN.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/web-search-api-get-started.html
    """
    iam = ctx.client("iam")
    agentcore = ctx.client("bedrock-agentcore")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    tool_arn = f"arn:{partition}:bedrock-agentcore:{ctx.region}:aws:tool/{_TOOL_ID}"

    def search(client):
        return client.invoke_web_search(webSearchId=_TOOL_ID, searchQuery=_QUERY, maxResults=3)

    # Positive control: the identical search answers for a caller allowed to search.
    control = search(agentcore)
    assert control["results"], f"the allowed caller's search returned no results: {control!r}"

    role_name, role_arn = _make_caller_role(ctx, iam, partition)
    caller = _assume(ctx, role_arn)
    as_role_iam = ctx.client("iam", creds=caller)
    as_role = ctx.client("bedrock-agentcore", creds=caller)
    # The role's own policy is in effect before the search is graded.
    listed = _until_allowed(lambda: as_role_iam.list_role_policies(RoleName=role_name),
                            "ListRolePolicies on the role's own policies")
    assert listed["PolicyNames"] == ["probe"], f"inline policies were {listed['PolicyNames']!r}"

    code, message = _refusal(lambda: search(as_role))
    # The web search tool answers a denied caller with this fixed message, not the IAM wording.
    expected = "the request is not authorized"
    assert (code, message) == ("AccessDeniedException", expected), (
        f"expected AccessDeniedException {expected!r}, got {code!r} {message!r}"
    )

    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "bedrock-agentcore:InvokeWebSearch",
                       "Resource": tool_arn}],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="search", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(lambda: _drop(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="search"), "NoSuchEntity"))

    granted = _until_allowed(lambda: search(as_role), "InvokeWebSearch after the grant")
    results = granted["results"]
    assert 1 <= len(results) <= 3, f"expected 1 to 3 results under maxResults=3, got {len(results)}"
    assert all(r.get("text") for r in results), (
        f"every result carries a text extract; got keys {[sorted(r) for r in results]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
