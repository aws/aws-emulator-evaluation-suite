"""deleting-stream-resource-policy-revokes-role-reads-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleting-stream-resource-policy-revokes-role-reads-rejected"
GROUP = "resource-policy"
SERVICES = ["iam", "kinesis"]

_TAG = "deleting-stream-resource-policy-revokes-role-reads"
_SESSION = "sim2real-xsvc-reader"
_PAYLOAD = b"record-written-by-the-owner"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises naming its answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _masked(message: str, **values: str) -> str:
    """``message`` with each run-specific value written as its ``<name>`` placeholder."""
    for name, value in values.items():
        message = message.replace(value, f"<{name}>")
    return message


def _retry(fn, codes: tuple[str, ...], *, attempts: int = 10, first_s: float = 1.0):
    """Call ``fn`` until it stops raising one of ``codes`` (IAM propagation), backing off."""
    delay = first_s
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _wait_stream_active(kinesis, name: str) -> str:
    deadline = time.monotonic() + 180
    status = None
    while time.monotonic() < deadline:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        status = summary["StreamStatus"]
        if status == "ACTIVE":
            return summary["StreamARN"]
        time.sleep(2)
    raise AssertionError(f"stream {name!r} stayed {status!r}, never ACTIVE")


def _delete_stream(kinesis, name: str) -> None:
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            kinesis.describe_stream_summary(StreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name!r} still present 120 s after DeleteStream")


def _await_grant(fn, *, budget_s: float = 90.0):
    """Call ``fn`` until a resource policy grant takes effect; it raises AccessDenied until then."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"the resource policy grant never took effect in {budget_s} s: "
                    f"{exc.response['Error'].get('Message')!r}"
                ) from exc
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _await_denial(fn, *, budget_s: float = 90.0) -> tuple[str, str]:
    """Call ``fn`` until a revoked grant stops serving it; the refusal it then raises."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AccessDeniedException":
                return "AccessDeniedException", exc.response["Error"].get("Message", "")
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the role was still served {budget_s} s after the delete")
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DeleteResourcePolicy removes the only grant a role with no identity policy has, so its
    reads of the stream are refused while the owner still reads; putting the policy back restores
    them.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/controlling-access.html
    """
    iam = ctx.client("iam")
    kinesis = ctx.client("kinesis")
    sts = ctx.client("sts")

    role_name = ctx.unique_name("sim2real-xsvc-kds-rv-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    stream = ctx.unique_name("sim2real-xsvc-kds-rv-")
    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": _TAG})
    ctx.on_cleanup(_teardown(lambda: _delete_stream(kinesis, stream), "ResourceNotFoundException"))
    stream_arn = _wait_stream_active(kinesis, stream)
    shard_id = kinesis.put_record(StreamARN=stream_arn, Data=_PAYLOAD, PartitionKey="pk")["ShardId"]

    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "ReaderReadsStream",
            "Effect": "Allow",
            "Principal": {"AWS": role_arn},
            "Action": ["kinesis:GetShardIterator", "kinesis:GetRecords"],
            "Resource": stream_arn,
        }],
    })
    # A just-created role can be refused as a principal until IAM has propagated it.
    _retry(lambda: kinesis.put_resource_policy(ResourceARN=stream_arn, Policy=policy),
           ("InvalidArgumentException",))

    creds = _retry(lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION),
                   ("AccessDenied",))["Credentials"]
    as_role = ctx.client("kinesis", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    caller = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION}"

    def role_iterator() -> str:
        return as_role.get_shard_iterator(StreamARN=stream_arn, ShardId=shard_id,
                                          ShardIteratorType="TRIM_HORIZON")["ShardIterator"]

    # Fresh role credentials can be unrecognised for a moment, as can a fresh grant.
    granted = _await_grant(lambda: _retry(
        lambda: _read_shard(as_role, stream_arn, shard_id), ("UnrecognizedClientException",)))
    assert granted == [_PAYLOAD], f"under the policy the role read {granted!r}"
    held = role_iterator()

    kinesis.delete_resource_policy(ResourceARN=stream_arn)
    stored = json.loads(kinesis.get_resource_policy(ResourceARN=stream_arn)["Policy"])
    assert stored == {}, f"after DeleteResourcePolicy the stream's policy reads {stored!r}"

    code, message = _await_denial(role_iterator)
    denied = (code, _masked(message, caller=caller, stream=stream_arn))
    assert denied == (
        "AccessDeniedException",
        "User: <caller> is not authorized to perform: kinesis:GetShardIterator on resource: "
        "<stream> because no identity-based policy allows the kinesis:GetShardIterator action",
    ), f"the role's GetShardIterator after the delete gave {denied!r}"
    code, message = _refusal(lambda: as_role.get_records(StreamARN=stream_arn, ShardIterator=held))
    held_read = (code, _masked(message, caller=caller, stream=stream_arn))
    assert held_read == (
        "AccessDeniedException",
        "User: <caller> is not authorized to perform: kinesis:GetRecords on resource: "
        "<stream> because no identity-based policy allows the kinesis:GetRecords action",
    ), f"GetRecords on an iterator issued before the delete gave {held_read!r}"

    owner = _read_shard(kinesis, stream_arn, shard_id)
    assert owner == [_PAYLOAD], f"the owner read {owner!r} after the delete"

    kinesis.put_resource_policy(ResourceARN=stream_arn, Policy=policy)
    restored = _await_grant(lambda: _read_shard(as_role, stream_arn, shard_id))
    assert restored == [_PAYLOAD], f"with the policy put back the role read {restored!r}"


def _read_shard(kinesis, stream_arn: str, shard_id: str) -> list[bytes]:
    """Every record in the shard: follow the iterator until an empty batch at the tip."""
    iterator = kinesis.get_shard_iterator(StreamARN=stream_arn, ShardId=shard_id,
                                          ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    data: list[bytes] = []
    for _ in range(30):
        out = kinesis.get_records(StreamARN=stream_arn, ShardIterator=iterator)
        data.extend(r["Data"] for r in out["Records"])
        if not out["Records"] and out.get("MillisBehindLatest") == 0:
            return data
        iterator = out["NextShardIterator"]
        time.sleep(0.5)
    raise AssertionError(f"the shard read never reached the tip; {len(data)} record(s) so far")



if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
