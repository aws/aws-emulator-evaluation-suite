"""deploy-cfn-kinesis-stream-tag-update-keeps-stream-and-its-records."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-kinesis-stream-tag-update-keeps-stream-and-its-records"
GROUP = "deploy"
SERVICES = ["cloudformation", "kinesis"]

_PAYLOAD = b"order-7731:accepted"
_ARN = re.compile(r"^arn:aws[a-z-]*:kinesis:[a-z0-9-]+:\d{12}:stream/(?P<name>[A-Za-z0-9_.-]+)$")


def _body(stream: str, labels: dict) -> str:
    """One single-shard stream carrying ``labels`` as its template tags."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Feed": {
                "Type": "AWS::Kinesis::Stream",
                "Properties": {
                    "Name": stream,
                    "ShardCount": 1,
                    "Tags": [{"Key": k, "Value": v} for k, v in sorted(labels.items())],
                },
            },
        },
        "Outputs": {"FeedArn": {"Value": {"Fn::GetAtt": ["Feed", "Arn"]}}},
    })


def _wait_stack(cfn, stack_id: str, budget_s: float = 600.0) -> str:
    """Poll until the stack leaves every *_IN_PROGRESS status; return that status."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack and require DELETE_COMPLETE."""
    if cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    final = _wait_stack(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete finished {final!r}")


def _plan(cfn, ctx, stack_id: str, body: str):
    """Build an UPDATE change set and return its id with one row per resource change."""
    cs_id = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-tagupd-cs-"),
        ChangeSetType="UPDATE", TemplateBody=body)["Id"]
    deadline = time.monotonic() + 300
    while True:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after 300s")
        time.sleep(2)
    assert cs["Status"] == "CREATE_COMPLETE", f"the tag change set finished {cs['Status']!r}"
    rows = [(c["ResourceChange"]["Action"], c["ResourceChange"]["LogicalResourceId"],
             c["ResourceChange"].get("Replacement"),
             sorted((d["Target"].get("Attribute"), d["Target"].get("Name"),
                     d["Target"].get("RequiresRecreation"))
                    for d in c["ResourceChange"].get("Details", [])))
            for c in cs["Changes"]]
    return cs_id, rows


def _user_tags(kin, arn: str) -> dict:
    """The stream's tags without the aws:-prefixed ones AWS adds itself."""
    listed = kin.list_tags_for_resource(ResourceARN=arn)["Tags"]
    return {t["Key"]: t["Value"] for t in listed if not t["Key"].startswith("aws:")}


def _read_all(kin, stream: str) -> list:
    """Every record on the only shard from TRIM_HORIZON to the tip, as (sequence, data)."""
    shard = kin.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    it = kin.get_shard_iterator(StreamName=stream, ShardId=shard,
                                ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    got = []
    for _ in range(30):
        page = kin.get_records(ShardIterator=it, Limit=100)
        got += [(r["SequenceNumber"], r["Data"]) for r in page["Records"]]
        if not page["Records"] and page.get("MillisBehindLatest") == 0:
            return got
        it = page["NextShardIterator"]
        time.sleep(1)
    raise AssertionError(f"the shard read did not reach the tip in 30 batches; read {len(got)}")


def _refused(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; returning normally fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A stack update that changes, adds and drops AWS::Kinesis::Stream tags is planned and applied
    without replacement: the stream keeps its ARN, creation time and records, and lists the new tags.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-kinesis-stream.html
    """
    cfn = ctx.client("cloudformation")
    kin = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-tagupd-")
    first = {"sim2real": CHECK, "team": "ingest", "tier": "bronze"}
    second = {"sim2real": CHECK, "team": "analytics", "owner": "platform"}

    stack_id = cfn.create_stack(StackName=ctx.unique_name("sim2real-tagupd-stack-"),
                                TemplateBody=_body(stream, first),
                                Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
    status = _wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"the stream stack finished {status!r}"

    arn = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"][0]["OutputValue"]
    m = _ARN.match(arn)
    assert m and m.group("name") == stream, f"GetAtt Arn {arn!r} is not this stream's ARN"
    summary = kin.describe_stream_summary(StreamARN=arn)["StreamDescriptionSummary"]
    born = summary["StreamCreationTimestamp"]
    assert _user_tags(kin, arn) == first, f"the created stream lists {_user_tags(kin, arn)!r}"
    seq = kin.put_record(StreamARN=arn, Data=_PAYLOAD, PartitionKey="k")["SequenceNumber"]
    assert re.fullmatch(r"\d{20,}", seq), f"PutRecord returned sequence number {seq!r}"

    cs_id, rows = _plan(cfn, ctx, stack_id, _body(stream, second))
    assert rows == [("Modify", "Feed", "False", [("Properties", "Tags", "Never")])], (
        f"the tag change planned {rows!r}")
    cfn.execute_change_set(ChangeSetName=cs_id)
    status = _wait_stack(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"the tag update finished {status!r}"

    after = kin.describe_stream_summary(StreamARN=arn)["StreamDescriptionSummary"]
    kept = (after["StreamARN"] == arn, after["StreamCreationTimestamp"] == born,
            after["StreamStatus"])
    assert kept == (True, True, "ACTIVE"), (
        f"after the tag update (same ARN, same creation time, status) read {kept!r}")
    assert _user_tags(kin, arn) == second, f"the updated stream lists {_user_tags(kin, arn)!r}"
    records = _read_all(kin, stream)
    assert records == [(seq, _PAYLOAD)], (
        f"the stream holds {len(records)} record(s) after the update: {records!r}")

    _drop_stack(cfn, stack_id)
    gone = _refused(lambda: kin.list_tags_for_resource(ResourceARN=arn))
    assert gone == ("ResourceNotFoundException",
                    f"Stream {stream} under account {ctx.account} not found."), (
        f"ListTagsForResource after the stack delete answered {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
