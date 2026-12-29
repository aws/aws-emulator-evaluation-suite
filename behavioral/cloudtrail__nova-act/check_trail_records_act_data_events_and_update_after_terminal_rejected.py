"""trail-records-act-data-events-and-update-after-terminal-rejected."""
from __future__ import annotations

import gzip
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trail-records-act-data-events-and-update-after-terminal-rejected"
GROUP = "audit"
SERVICES = ["cloudtrail", "nova-act", "s3"]

# Nova Act is served from us-east-1 only; a single-Region trail there records its data events.
_NOVA_REGION = "us-east-1"
_SOURCE = "nova-act.amazonaws.com"
# A trail delivers log files about every five minutes; this bounds the wait, it is no contract.
_DELIVERY_BUDGET_S = 1200.0
_ROUND_GAP_S = 30.0
_MAX_ROUNDS = 8
_STEPS = ("CreateSession", "CreateAct", "UpdateAct", "refused")
_TERMINAL = ("ValidationException", "Act in unexpected state")
# Run, session and act ids are UUID strings in the service model.
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _token() -> str:
    return uuid.uuid4().hex + uuid.uuid4().hex


def _model(nova) -> tuple:
    """A model alias that version 1 clients may run, with that version."""
    listed = nova.list_models(clientCompatibilityVersion=1)
    aliases = sorted(a["aliasName"] for a in listed.get("modelAliases", []) if a.get("aliasName"))
    assert aliases, f"ListModels offered no model alias to a version 1 client: {listed!r}"
    return ("nova-act-latest" if "nova-act-latest" in aliases else aliases[0]), 1


def _uuid(what: str, value) -> str:
    """``value``, once it is a UUID string as the model types every Nova Act id."""
    assert isinstance(value, str) and _UUID.fullmatch(value), (
        f"{what} is no UUID: {type(value).__name__} of length "
        f"{len(value) if isinstance(value, str) else 0}"
    )
    return value


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every log file and then the bucket, again if one more file lands meanwhile."""
    for attempt in range(6):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(2 ** attempt)


def _bucket_policy(bucket: str, partition: str, account: str, trail_arn: str) -> str:
    """Let only this trail check the bucket ACL and write under this account's log prefix."""
    who = {"Service": "cloudtrail.amazonaws.com"}
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AclCheck", "Effect": "Allow", "Principal": who, "Action": "s3:GetBucketAcl",
             "Resource": f"arn:{partition}:s3:::{bucket}",
             "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}}},
            {"Sid": "Deliver", "Effect": "Allow", "Principal": who, "Action": "s3:PutObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/AWSLogs/{account}/*",
             "Condition": {"StringEquals": {"aws:SourceArn": trail_arn,
                                            "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    })


def _collect(s3, bucket: str, prefix: str, read: set, records: dict) -> None:
    """Add the records of every log file not read yet, keyed by request id."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            if obj["Key"] in read or not obj["Key"].endswith(".json.gz"):
                continue
            read.add(obj["Key"])
            blob = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
            for rec in json.loads(gzip.decompress(blob)).get("Records", []):
                if rec.get("requestID"):
                    records[rec["requestID"]] = rec


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A trail selecting Nova Act data events delivers CreateSession, CreateAct and UpdateAct as
    nova-act.amazonaws.com data events naming their definition, without the act's task text, and an
    UpdateAct refused on a finished act with its ValidationException, the act left SUCCEEDED.
    """
    nova = ctx.client("nova-act", region=_NOVA_REGION)
    ct = ctx.client("cloudtrail", region=_NOVA_REGION)
    s3 = ctx.client("s3")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    name = ctx.unique_name("sim2real-xsvc-nat-")
    nova.create_workflow_definition(name=name, clientToken=_token())
    ctx.on_cleanup(_teardown(lambda: nova.delete_workflow_definition(workflowDefinitionName=name),
                             "ResourceNotFoundException"))
    definition_arn = nova.get_workflow_definition(workflowDefinitionName=name)["arn"]
    arn_form = re.fullmatch(
        rf"arn:([a-z-]+):nova-act:{_NOVA_REGION}:{ctx.account}:workflow-definition/"
        rf"{re.escape(name)}", definition_arn if isinstance(definition_arn, str) else "")
    assert arn_form, "GetWorkflowDefinition answered an arn that is not this definition's ARN"
    partition = arn_form.group(1)
    model_id, version = _model(nova)
    run_id = nova.create_workflow_run(
        workflowDefinitionName=name, modelId=model_id, clientToken=_token(),
        clientInfo={"compatibilityVersion": version},
    )["workflowRunId"]
    ctx.on_cleanup(_teardown(
        lambda: nova.delete_workflow_run(workflowDefinitionName=name, workflowRunId=run_id),
        "ResourceNotFoundException"))
    _uuid("the CreateWorkflowRun workflowRunId", run_id)

    bucket = ctx.unique_name("sim2real-xsvc-nat-log-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})
    trail = ctx.unique_name("sim2real-xsvc-nat-trail-")
    trail_arn = f"arn:{partition}:cloudtrail:{_NOVA_REGION}:{ctx.account}:trail/{trail}"
    s3.put_bucket_policy(Bucket=bucket,
                         Policy=_bucket_policy(bucket, partition, ctx.account, trail_arn))
    ct.create_trail(Name=trail, S3BucketName=bucket, IsMultiRegionTrail=False,
                    IncludeGlobalServiceEvents=False, TagsList=tag)
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))
    # CloudTrail refuses a resources.ARN selector for these types, so the trail selects both
    # types and the records are matched to this check's calls by request id.
    ct.put_event_selectors(TrailName=trail, AdvancedEventSelectors=[
        {"Name": kind.rsplit(":", 1)[1], "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Data"]},
            {"Field": "resources.type", "Equals": [kind]},
        ]} for kind in ("AWS::NovaAct::WorkflowDefinition", "AWS::NovaAct::WorkflowRun")
    ])
    ct.start_logging(Name=trail)
    status = ct.get_trail_status(Name=trail)
    assert status["IsLogging"] is True, f"the trail is not logging after StartLogging: {status!r}"

    def _round() -> dict:
        task = f"Report the word ready. {uuid.uuid4().hex}"
        session = nova.create_session(workflowDefinitionName=name, workflowRunId=run_id,
                                      clientToken=_token())
        session_id = _uuid("the CreateSession sessionId", session["sessionId"])
        where = {"workflowDefinitionName": name, "workflowRunId": run_id,
                 "sessionId": session_id}
        act = nova.create_act(**where, task=task, clientToken=_token())
        act_id = _uuid("the CreateAct actId", act["actId"])
        assert len({run_id, session_id, act_id}) == 3, "the run, session and act share an id"
        done = nova.update_act(**where, actId=act_id, status="SUCCEEDED")
        try:
            out = nova.update_act(**where, actId=act_id, status="FAILED",
                                  error={"message": "late failure", "type": "Client"})
        except ClientError as exc:
            refused = exc.response
        else:
            raise AssertionError(f"UpdateAct moved a SUCCEEDED act again: {out!r}")
        got = (refused["Error"]["Code"], refused["Error"]["Message"])
        assert got == _TERMINAL, f"UpdateAct on a SUCCEEDED act was answered {got!r}"
        # ListActs may trail the update; read until the act shows its terminal status.
        states: dict = {}
        for wait in (1, 2, 2, 4, 4, 8, 8, 8):
            states = {a["actId"]: a["status"] for a in nova.list_acts(**where)["actSummaries"]}
            if states.get(act_id) == "SUCCEEDED":
                break
            time.sleep(wait)
        assert states == {act_id: "SUCCEEDED"}, f"after the refusal the acts read {states!r}"
        return {"CreateSession": session["ResponseMetadata"]["RequestId"],
                "CreateAct": act["ResponseMetadata"]["RequestId"],
                "UpdateAct": done["ResponseMetadata"]["RequestId"],
                "refused": refused["ResponseMetadata"]["RequestId"],
                "task": task, "message": got[1], "session": session_id}

    # Capture starts some moments after StartLogging and nothing reports when, so rounds repeat
    # until one is seen, plus one more that falls wholly inside capture; the first round
    # delivered whole is graded.
    prefix = f"AWSLogs/{ctx.account}/CloudTrail/{_NOVA_REGION}/"
    left = ctx.time_left()
    budget = _DELIVERY_BUDGET_S if left is None else max(5.0, min(_DELIVERY_BUDGET_S, left - 240))
    deadline = time.monotonic() + budget
    read: set = set()
    records: dict = {}
    rounds: list = []
    next_at = time.monotonic()
    pause = 2.0
    while True:
        seen = next((i for i, r in enumerate(rounds)
                     if any(r[s] in records for s in _STEPS)), None)
        want_more = seen is None or len(rounds) <= seen + 1
        if want_more and len(rounds) < _MAX_ROUNDS and time.monotonic() >= next_at:
            rounds.append(_round())
            next_at = time.monotonic() + _ROUND_GAP_S
        _collect(s3, bucket, prefix, read, records)
        complete = [i for i, r in enumerate(rounds) if all(r[s] in records for s in _STEPS)]
        if complete:
            graded = complete[0]
            break
        if time.monotonic() > deadline:
            status = ct.get_trail_status(Name=trail)
            raise AssertionError(
                f"within {budget:.0f}s the trail delivered rounds {complete!r} of {len(rounds)} "
                f"whole; {len(read)} log file(s), {len(records)} record(s); last delivery error "
                f"{status.get('LatestDeliveryError')!r}"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    ct.stop_logging(Name=trail)
    picked = rounds[graded]

    fields = ("eventSource", "eventName", "eventCategory", "managementEvent", "readOnly",
              "errorCode", "errorMessage", "awsRegion")
    shapes = {s: {f: records[picked[s]].get(f) for f in fields} for s in _STEPS}
    expected = {s: {"eventSource": _SOURCE, "eventName": s, "eventCategory": "Data",
                    "managementEvent": False, "readOnly": False, "errorCode": None,
                    "errorMessage": None, "awsRegion": _NOVA_REGION}
                for s in ("CreateSession", "CreateAct", "UpdateAct")}
    expected["refused"] = {**expected["UpdateAct"], "errorCode": _TERMINAL[0],
                           "errorMessage": picked["message"]}
    assert shapes == expected, f"the round's calls were delivered as {shapes!r}"
    for s in _STEPS:
        named = {r.get("ARN") for r in records[picked[s]].get("resources", [])}
        assert definition_arn in named, (
            f"the {s} record names resources {sorted(named)!r}, not its workflow definition"
        )
    params = records[picked["CreateAct"]].get("requestParameters")
    sent = {k: params.get(k) for k in ("workflowRunId", "sessionId")} if isinstance(
        params, dict) else params
    assert sent == {"workflowRunId": run_id, "sessionId": picked["session"]}, (
        f"the CreateAct record's requestParameters do not name its run and session: {sent!r}"
    )
    assert picked["task"] not in json.dumps(records[picked["CreateAct"]]), (
        "the CreateAct record carries the act's task text"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
