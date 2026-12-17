"""iam-graphql-request-signed-with-session-credentials-resolves-the-calling-identity."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iam-graphql-request-signed-with-session-credentials-resolves-the-calling-identity"
GROUP = "authorization"
SERVICES = ["appsync", "iam", "sts"]

_SCHEMA = """
type Caller {
  accountId: String
  userArn: String
}
type Query {
  caller: Caller
}
schema {
  query: Query
}
"""
# A NONE data source: the resolver answers from the request's own identity, no backend involved.
_RESOLVER = """
export function request(ctx) {
  return { payload: null };
}
export function response(ctx) {
  return { accountId: ctx.identity.accountId, userArn: ctx.identity.userArn };
}
"""
_QUERY = json.dumps({"query": "query { caller { accountId userArn } }"})
_TAGS = {"sim2real": "true"}


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises, unless the resource is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _iam_api(ctx):
    """An AWS_IAM GraphQL API whose one query field echoes the caller; (GRAPHQL URI, ARN)."""
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-iamtok-"), authenticationType="AWS_IAM", tags=_TAGS
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    delay, deadline = 1.0, time.monotonic() + 120
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)["status"]
        if status in ("SUCCESS", "FAILED"):
            break
        assert time.monotonic() < deadline, f"schema creation still {status!r} after 120 s"
        time.sleep(delay)
        delay = min(delay * 2, 10.0)
    assert status == "SUCCESS", f"schema creation ended {status!r}"
    appsync.create_data_source(apiId=api_id, name="Echo", type="NONE")
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="caller", kind="UNIT", dataSourceName="Echo",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_RESOLVER,
    )
    url = (api.get("uris") or {}).get("GRAPHQL")
    assert url, f"CreateGraphqlApi published no GRAPHQL endpoint: {api.get('uris')!r}"
    return url, api["arn"]


def _post(ctx, graphql_url, credentials):
    """POST the caller query SigV4-signed for appsync with ``credentials``; (status, JSON body)."""
    url, route = ctx.endpoint_route(graphql_url)
    request = AWSRequest(method="POST", url=url, data=_QUERY,
                         headers={"Content-Type": "application/json"})
    SigV4Auth(credentials, "appsync", ctx.region).add_auth(request)
    headers = {**dict(request.headers.items()), **route}
    resp = requests.post(url, data=_QUERY, headers=headers, verify=ctx.http_verify, timeout=30)
    try:
        return resp.status_code, resp.json(), headers
    except ValueError:
        return resp.status_code, {"raw": resp.text[:300]}, headers


def _session(ctx, api_arn):
    """Temporary credentials from AssumeRole on a run-owned role allowed to query only ``api_arn``.

    The new role is retried, at most 10 times, only while STS cannot assume it yet.
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-iamtok-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{api_arn.split(':')[1]}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "true"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "appsync:GraphQL", "Resource": f"{api_arn}/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="query", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="query"),
                             "NoSuchEntity"))
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=arn, RoleSessionName="sim2real", DurationSeconds=900)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    got = got["Credentials"]
    assert got["AccessKeyId"] and got["SessionToken"], "AssumeRole returned no temporary keys"
    return got


def _post_until_served(ctx, graphql_url, credentials):
    """``_post`` retried, at most 10 times, while the new API or role is not serving yet.

    Only a connection failure or a 401/403 counts as not yet serving; any other answer returns.
    """
    delay = 1.0
    for attempt in range(10):
        try:
            answer = _post(ctx, graphql_url, credentials)
        except requests.RequestException:
            if attempt == 9:
                raise
        else:
            if answer[0] not in (401, 403) or attempt == 9:
                return answer
        time.sleep(delay)
        delay = min(delay * 2, 10.0)


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A GraphQL request on an AWS_IAM API signed with assumed-role credentials, token included,
    resolves with ctx.identity naming the same account and user ARN STS reports for those keys."""
    url, api_arn = _iam_api(ctx)
    temp = _session(ctx, api_arn)
    creds = Credentials(temp["AccessKeyId"], temp["SecretAccessKey"], temp["SessionToken"])
    sts = ctx.client("sts", creds={"aws_access_key_id": temp["AccessKeyId"],
                                   "aws_secret_access_key": temp["SecretAccessKey"],
                                   "aws_session_token": temp["SessionToken"]})
    who = sts.get_caller_identity()

    status, body, headers = _post_until_served(ctx, url, creds)
    assert any(k.lower() == "x-amz-security-token" for k in headers), "the session token was not sent"
    assert status == 200, f"the signed request answered {status}: {body!r}"
    assert not body.get("errors"), f"the signed request resolved with errors: {body!r}"
    caller = (body.get("data") or {}).get("caller") or {}
    assert caller.get("accountId") == who["Account"] == ctx.account, (
        f"ctx.identity.accountId resolved {caller.get('accountId')!r}, expected the run's account"
    )
    assert caller.get("userArn") == who["Arn"], (
        f"ctx.identity.userArn resolved a value of length {len(caller.get('userArn') or '')}, "
        f"expected the {len(who['Arn'])}-character ARN STS reports for the same keys"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
