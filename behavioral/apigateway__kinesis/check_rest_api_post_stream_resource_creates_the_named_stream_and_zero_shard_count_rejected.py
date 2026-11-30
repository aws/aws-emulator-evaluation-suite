"""rest-api-post-stream-resource-creates-the-named-stream-and-zero-shard-count-rejected."""

from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-post-stream-resource-creates-the-named-stream-and-zero-shard-count-rejected"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_PROPAGATING = ("AccessDeniedException", "UnrecognizedClientException")

# The client's body supplies ShardCount; the path supplies the name; the tag marks the stream ours.
_CREATE_TEMPLATE = (
    '{"ShardCount": $input.path(\'$.ShardCount\'), '
    "\"StreamName\": \"$input.params('stream-name')\", "
    '"Tags": {"sim2real": "' + CHECK[:40] + '"}}'
)


def _quiet_if_missing(undo, *missing: str):
    """Teardown that tolerates only the resource's not-found codes."""

    def act() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return act


def _summary(kinesis, name: str):
    """DescribeStreamSummary of ``name``, or None when Kinesis has no such stream."""
    try:
        return kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_if_present(kinesis, name: str) -> None:
    """Delete a stream the API may have created, once it is out of CREATING."""
    deadline = time.monotonic() + 45
    while True:
        found = _summary(kinesis, name)
        if found is None:
            return
        if found["StreamStatus"] in ("ACTIVE", "UPDATING"):
            kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
            return
        if found["StreamStatus"] == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stream still {found['StreamStatus']!r}; it was not deleted")
        time.sleep(2)


def _post_once(ctx, url: str, payload: dict) -> tuple[int, str]:
    """SigV4-signed POST of ``payload`` as JSON to an execute-api URL."""
    cred = ctx.client("apigateway")._request_signer._credentials.get_frozen_credentials()
    body = json.dumps(payload)
    req = AWSRequest(method="POST", url=url, data=body,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(cred, "execute-api", ctx.region).add_auth(req)
    out = requests.post(url, data=body, headers=dict(req.headers), verify=ctx.http_verify,
                        timeout=30)
    return out.status_code, out.text


def _post(ctx, url: str, payload: dict) -> tuple[int, str]:
    """_post_once, repeated while the fresh credentials role is not yet usable end to end."""
    answer = (0, "")
    for attempt in range(8):
        answer = _post_once(ctx, url, payload)
        # API Gateway answers 500 while it cannot assume the role; Kinesis may still reject
        # the role's new session or grant for a short while after it is created.
        if answer[0] != 500 and not any(m in answer[1] for m in _PROPAGATING):
            return answer
        time.sleep(min(2 * (attempt + 1), 10))
    return answer


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """POST /streams/{stream-name} proxied to Kinesis CreateStream creates the path's stream with the
    body's shard count and the mapped tag; a ShardCount of 0 is refused and creates no stream.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_CreateStream.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")
    made = ctx.unique_name("sim2real-xsvc-mkproxy-")
    refused = ctx.unique_name("sim2real-xsvc-mkproxy-")

    role = ctx.unique_name("sim2real-xsvc-mkproxy-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "apigateway.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK[:40]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quiet_if_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    stream_arns = [
        f"arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/{n}" for n in (made, refused)
    ]
    iam.put_role_policy(
        RoleName=role,
        PolicyName="create-own-streams",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["kinesis:CreateStream", "kinesis:AddTagsToStream"],
                        "Resource": stream_arns,
                    }
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _quiet_if_missing(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="create-own-streams"),
            "NoSuchEntity",
        )
    )

    api_id = ag.create_rest_api(
        name=made, endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK[:40]}
    )["id"]
    ctx.on_cleanup(
        _quiet_if_missing(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException")
    )
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    streams = ag.create_resource(restApiId=api_id, parentId=root, pathPart="streams")["id"]
    named = ag.create_resource(restApiId=api_id, parentId=streams, pathPart="{stream-name}")["id"]
    ag.put_method(restApiId=api_id, resourceId=named, httpMethod="POST", authorizationType="AWS_IAM")
    ag.put_integration(
        restApiId=api_id,
        resourceId=named,
        httpMethod="POST",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/CreateStream",
        credentials=role_arn,
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"
        },
        requestTemplates={"application/json": _CREATE_TEMPLATE},
        passthroughBehavior="NEVER",
    )
    for code, pattern in (("200", ""), ("400", "4\\d{2}")):
        ag.put_method_response(restApiId=api_id, resourceId=named, httpMethod="POST",
                               statusCode=code)
        ag.put_integration_response(
            restApiId=api_id, resourceId=named, httpMethod="POST", statusCode=code,
            selectionPattern=pattern,
        )
    ag.create_deployment(restApiId=api_id, stageName="live")
    base = ctx.api_url(api_id, "live")

    # Registered before the POST: the API, not the check, creates this stream.
    ctx.on_cleanup(lambda: _remove_if_present(kinesis, made))
    answer = (0, "")
    for attempt in range(8):
        answer = _post(ctx, f"{base}/streams/{made}", {"ShardCount": 1})
        if answer[0] == 200:
            break
        time.sleep(min(2 * (attempt + 1), 10))
    assert answer[0] == 200, f"the CreateStream proxy never answered 200: {answer!r}"

    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else min(180.0, left - 90))
    while True:
        created = _summary(kinesis, made)
        if created is not None and created["StreamStatus"] == "ACTIVE":
            break
        assert time.monotonic() < deadline, f"the proxied stream never became ACTIVE: {created!r}"
        time.sleep(2)
    assert created["OpenShardCount"] == 1, (
        f"the stream has {created['OpenShardCount']} open shards, the body asked for 1"
    )
    assert created["StreamModeDetails"]["StreamMode"] == "PROVISIONED", (
        f"stream mode {created['StreamModeDetails']!r}, expected PROVISIONED for a ShardCount"
    )
    tags_seen = {
        t["Key"]: t["Value"] for t in kinesis.list_tags_for_stream(StreamName=made)["Tags"]
    }
    assert tags_seen.get("sim2real") == CHECK[:40], f"the mapped tag is missing: {tags_seen!r}"

    # The legal neighbour 1 succeeded; 0 is below the ShardCount minimum and is refused.
    ctx.on_cleanup(lambda: _remove_if_present(kinesis, refused))
    status, text = _post(ctx, f"{base}/streams/{refused}", {"ShardCount": 0})
    assert status == 400, f"ShardCount 0 answered {status}: {text[:300]!r}"
    assert json.loads(text) == {
        "__type": "ValidationException",
        "message": (
            "1 validation error detected: Value '0' at 'shardCount' failed to satisfy "
            "constraint: Member must have value greater than or equal to 1"
        ),
    }, f"refusal body was {text[:300]!r}"
    assert _summary(kinesis, refused) is None, "the refused CreateStream left a stream behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
