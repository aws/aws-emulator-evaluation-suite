"""invoke-web-search-explicit-deny-beside-allow-refused."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-web-search-explicit-deny-beside-allow-refused"
GROUP = "error-semantics"
SERVICES = ["bedrock-agentcore", "iam"]

_TOOL_ID = "web-search.v1"
_QUERY = "Amazon SQS dead-letter queue redrive"
_SESSION = "deny-wins-caller"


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


def _document(role_arn: str, tool_arn: str, *, deny: bool) -> str:
    """The role's one policy: a probe, an Allow on the tool and, when deny, a Deny on it."""
    statements = [
        {"Effect": "Allow", "Action": "iam:ListRolePolicies", "Resource": role_arn},
        {"Effect": "Allow", "Action": "bedrock-agentcore:InvokeWebSearch", "Resource": tool_arn},
    ]
    if deny:
        statements.append({"Sid": "NoSearch", "Effect": "Deny",
                           "Action": "bedrock-agentcore:InvokeWebSearch", "Resource": "*"})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _until_allowed(fn, what: str):
    """fn() once IAM lets it through; a denial is waited out with bounded backoff."""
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
    """An explicit Deny on InvokeWebSearch outweighs an Allow on the tool in the same policy, so
    the search is refused; with the Deny statement removed the identical search answers.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
    """
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    tool_arn = f"arn:{partition}:bedrock-agentcore:{ctx.region}:aws:tool/{_TOOL_ID}"

    role_name = ctx.unique_name("sim2real-xsvc-wsdeny-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="search",
                        PolicyDocument=_document(role_arn, tool_arn, deny=True))
    ctx.on_cleanup(lambda: _drop(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="search"), "NoSuchEntity"))

    sts = ctx.client("sts")
    c = _until_allowed(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"],
        "AssumeRole of the new role")
    creds = {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
             "aws_session_token": c["SessionToken"]}
    as_role_iam = ctx.client("iam", creds=creds)
    as_role = ctx.client("bedrock-agentcore", creds=creds)

    def search():
        return as_role.invoke_web_search(webSearchId=_TOOL_ID, searchQuery=_QUERY, maxResults=2)

    # The probe shares the document with the Allow and the Deny: once it answers, both are live.
    listed = _until_allowed(lambda: as_role_iam.list_role_policies(RoleName=role_name),
                            "ListRolePolicies under the search document")
    assert listed["PolicyNames"] == ["search"], f"inline policies were {listed['PolicyNames']!r}"

    code, message = _refusal(search)
    assert (code, message) == ("AccessDeniedException", "the request is not authorized"), (
        f"the explicit Deny should refuse the search despite the Allow; got {code!r} {message!r}"
    )

    iam.put_role_policy(RoleName=role_name, PolicyName="search",
                        PolicyDocument=_document(role_arn, tool_arn, deny=False))
    stored = iam.get_role_policy(RoleName=role_name, PolicyName="search")["PolicyDocument"]
    effects = sorted(s["Effect"] for s in stored["Statement"])
    assert effects == ["Allow", "Allow"], f"the rewritten document's effects are {effects!r}"

    answered = _until_allowed(search, "InvokeWebSearch once the Deny was removed")
    results = answered["results"]
    assert 1 <= len(results) <= 2, f"expected 1 or 2 results under maxResults=2, got {len(results)}"
    assert all(r.get("text") for r in results), (
        f"every result carries a text extract; got keys {[sorted(r) for r in results]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
