"""delete-resource-policy-stream-id-outside-its-pattern-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-resource-policy-stream-id-outside-its-pattern-rejected"
GROUP = "resource-policy"
SERVICES = ["kinesis"]

_UPPER_ID = "ABCDEFGHIJKLMNOPQRST-ABC"
_LOWER_ID = "abcdefghijklmnopqrst-abc"
_ID_PATTERN = "[a-z0-9]{20}-[a-z0-9]{3}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every failure but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_stream(kinesis, name: str) -> None:
    """Delete the stream and wait until it no longer describes."""
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _wait_active(kinesis, name: str) -> str:
    """Poll the stream summary until ACTIVE; returns the stream ARN."""
    left = 120.0
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary["StreamARN"]
        if left <= 0:
            raise AssertionError(f"stream never became ACTIVE; last status {summary['StreamStatus']!r}")
        time.sleep(2)
        left -= 2


def _signed_call(ctx, kinesis, target: str, payload: dict) -> requests.Response:
    """POST one SigV4-signed JSON request to the service's regional endpoint, host labels aside."""
    url = ctx.service_url(f"https://kinesis.{ctx.region}.amazonaws.com")
    body = json.dumps(payload).encode()
    creds = kinesis._request_signer._credentials.get_frozen_credentials()
    request = AWSRequest(
        method="POST",
        url=url + "/",
        data=body,
        headers={
            "Content-Type": "application/x-amz-json-1.1",
            "X-Amz-Target": f"Kinesis_20131202.{target}",
        },
    )
    SigV4Auth(creds, "kinesis", ctx.region).add_auth(request)
    return requests.post(
        url + "/", data=body, headers=dict(request.headers), verify=ctx.http_verify, timeout=30
    )


def _policy_text(kinesis, arn: str) -> str:
    return kinesis.get_resource_policy(ResourceARN=arn)["Policy"]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """DeleteResourcePolicy refuses a StreamId holding upper-case letters by the StreamId pattern and
    leaves the stream's policy in place; the lower-case form of that StreamId is accepted and the
    policy is gone afterwards."""
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-behav-kinesis-rpsid-")
    kinesis.create_stream(StreamName=name, ShardCount=1)
    ctx.on_cleanup(_teardown(lambda n=name: _drop_stream(kinesis, n), "ResourceNotFoundException"))
    arn = _wait_active(kinesis, name)

    document = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "SameAccountSummary",
                "Effect": "Allow",
                "Principal": {"AWS": ctx.account},
                "Action": "kinesis:DescribeStreamSummary",
                "Resource": arn,
            }
        ],
    }
    kinesis.put_resource_policy(ResourceARN=arn, Policy=json.dumps(document))
    before = json.loads(_policy_text(kinesis, arn))
    assert [s["Sid"] for s in before["Statement"]] == ["SameAccountSummary"], (
        f"the stored policy holds statements {before['Statement']!r}"
    )

    refused = _signed_call(
        ctx, kinesis, "DeleteResourcePolicy", {"ResourceARN": arn, "StreamId": _UPPER_ID}
    )
    assert refused.status_code == 400, (
        f"an upper-case StreamId answered HTTP {refused.status_code}: {refused.text!r}"
    )
    error = refused.json()
    assert error.get("__type") == "ValidationException", (
        f"an upper-case StreamId was refused with {error!r}"
    )
    expected = (
        f"1 validation error detected: Value '{_UPPER_ID}' at 'streamId' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_ID_PATTERN}"
    )
    assert error.get("message") == expected, f"the refusal's message was {error.get('message')!r}"

    kept = json.loads(_policy_text(kinesis, arn))
    assert kept == before, f"after the refused delete the policy reads {kept!r}, not {before!r}"

    accepted = _signed_call(
        ctx, kinesis, "DeleteResourcePolicy", {"ResourceARN": arn, "StreamId": _LOWER_ID}
    )
    assert accepted.status_code == 200, (
        f"the lower-case StreamId answered HTTP {accepted.status_code}: {accepted.text!r}"
    )

    after = _policy_text(kinesis, arn)
    assert after == "{}", f"after the accepted delete the policy reads {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
