"""get-property-value-history-rejects-unissued-next-token."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-property-value-history-rejects-unissued-next-token"
GROUP = "data-plane"
SERVICES = ["iottwinmaker"]

_TAG = {"sim2real": "get-property-value-history-rejects-unissued-next-token"}
_PROPERTY = "Level"
_COMPONENT = "Gauge"
_PAGE = 2
_RAW_TOKEN_PREFIX = "offset-"
_GENERATED_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_TOKEN_TEXT = re.compile(r"[!-~]+")

# The connector keeps each property's series as one JSON object in the check's bucket and pages
# its reads with a plain offset token, so any page boundary is computable from the written data.
_CONNECTOR_SOURCE = '''
import json
import os
from datetime import datetime

import boto3

_s3 = boto3.client("s3")
_BUCKET = os.environ["SERIES_BUCKET"]
_PREFIX = "offset-"


def _key(ref):
    return "series/%s/%s/%s.json" % (ref["entityId"], ref["componentName"], ref["propertyName"])


def _load(key):
    try:
        return json.loads(_s3.get_object(Bucket=_BUCKET, Key=key)["Body"].read())
    except _s3.exceptions.NoSuchKey:
        return {}


def _instant(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def _write(event):
    pending = {}
    for entry in event["entries"]:
        key = _key(entry["entityPropertyReference"])
        series = pending.setdefault(key, _load(key))
        for point in entry["propertyValues"]:
            series[point["time"]] = point["value"]
    for key, series in pending.items():
        _s3.put_object(Bucket=_BUCKET, Key=key, Body=json.dumps(series).encode())
    return {"errorEntries": []}


def _read(event):
    low, high = _instant(event["startTime"]), _instant(event["endTime"])
    newest_first = event.get("orderByTime") == "DESCENDING"
    size = event.get("maxResults") or 25
    token = event.get("nextToken") or ""
    digits = token[len(_PREFIX):]
    offset = int(digits) if token.startswith(_PREFIX) and digits.isdigit() else 0
    histories, more = [], False
    for name in event["selectedProperties"]:
        ref = {"entityId": event["entityId"], "componentName": event["componentName"], "propertyName": name}
        series = _load(_key(ref))
        times = sorted((t for t in series if low <= _instant(t) <= high), key=_instant, reverse=newest_first)
        window = times[offset:offset + size]
        more = more or offset + size < len(times)
        histories.append({"entityPropertyReference": ref, "values": [{"time": t, "value": series[t]} for t in window]})
    answer = {"propertyValues": histories}
    if more:
        answer["nextToken"] = _PREFIX + str(offset + size)
    return answer


def handler(event, context):
    return _write(event) if "entries" in event else _read(event)
'''


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _gone(undo, *not_found):
    """A cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _instant(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def _empty_bucket_then_delete(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role):
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=120.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise past budget."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _wait_until(read, done, what, budget_s):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _state_or_gone(fn):
    """``fn()``'s status state, or 'GONE' once it answers ResourceNotFoundException."""
    try:
        return fn()["status"]["state"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _delete_and_wait(delete, describe, budget_s):
    """Delete a TwinMaker resource, retrying while its dependents finish deleting, then wait it out."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    for _ in range(10):
        try:
            delete()
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code not in ("ValidationException", "ConflictException") or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    else:
        raise AssertionError("delete was still refused after 10 attempts")
    _wait_until(lambda: _state_or_gone(describe), lambda s: s == "GONE", "deletion", budget_s)


def _workspace_gone(tm, workspace_id):
    try:
        tm.get_workspace(workspaceId=workspace_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _connector_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("connector.py", _CONNECTOR_SOURCE)
    return buf.getvalue()


def _trust(service):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}],
    })


def _allow(statements):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": a, "Resource": r} for a, r in statements],
    })


def _history(tm, scope, **extra):
    return tm.get_property_value_history(selectedProperties=[_PROPERTY], maxResults=_PAGE, **scope, **extra)


def _values(response):
    histories = response["propertyValues"]
    assert len(histories) == 1, f"expected one property history, got {histories!r}"
    ref = histories[0]["entityPropertyReference"]
    assert ref["propertyName"] == _PROPERTY, f"history names property {ref['propertyName']!r}"
    return [(_instant(v["time"]), v["value"]["doubleValue"]) for v in histories[0]["values"]]


def _walk(tm, scope, order):
    """Every page of the history in ``order``: a list of (values, nextToken) per page."""
    pages = []
    token = None
    for _ in range(10):
        extra = {"orderByTime": order}
        if token:
            extra["nextToken"] = token
        response = _history(tm, scope, **extra)
        token = response.get("nextToken")
        pages.append((_values(response), token))
        if not token:
            return pages
    raise AssertionError(f"{order} history did not end within 10 pages: {pages!r}")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetPropertyValueHistory pages a connector's values in the requested time order with tokens of its own,
    and refuses a nextToken it never issued, even the connector's raw one, while the issued token still works.

    Reference: https://docs.aws.amazon.com/iot-twinmaker/latest/guide/time-series-data-connectors.html
    Reference: https://docs.aws.amazon.com/iot-twinmaker/latest/guide/data-connector-interfaces.html
    """
    tm = ctx.client("iottwinmaker")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    tag_list = [{"Key": k, "Value": v} for k, v in _TAG.items()]

    bucket = ctx.unique_name("sim2real-tmh-").lower()
    # S3 refuses a LocationConstraint naming us-east-1, its default Region
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_gone(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag_list})
    bucket_arn = f"arn:aws:s3:::{bucket}"

    function_name = ctx.unique_name("sim2real-tmh-conn-")
    function_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{function_name}"

    workspace_role = ctx.unique_name("sim2real-tmh-ws-")
    workspace_role_arn = iam.create_role(
        RoleName=workspace_role, AssumeRolePolicyDocument=_trust("iottwinmaker.amazonaws.com"), Tags=tag_list
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, workspace_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=workspace_role,
        PolicyName="workspace",
        PolicyDocument=_allow([
            (["s3:GetBucket*", "s3:ListBucket", "s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
             [bucket_arn, f"{bucket_arn}/*"]),
            (["lambda:InvokeFunction"], [function_arn]),
        ]),
    )

    connector_role = ctx.unique_name("sim2real-tmh-fn-")
    connector_role_arn = iam.create_role(
        RoleName=connector_role, AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"), Tags=tag_list
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, connector_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=connector_role,
        PolicyName="series",
        PolicyDocument=_allow([
            (["s3:GetObject", "s3:PutObject"], [f"{bucket_arn}/series/*"]),
            (["s3:ListBucket"], [bucket_arn]),
        ]),
    )

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{function_name}"))
    code = _connector_zip()
    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=function_name, Runtime="python3.12", Role=connector_role_arn,
                Handler="connector.handler", Code={"ZipFile": code}, Timeout=30, MemorySize=128,
                Environment={"Variables": {"SERIES_BUCKET": bucket}}, Tags=_TAG,
            )
            break
        except ClientError as exc:
            # a role created moments ago is not yet assumable by Lambda
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=function_name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=function_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    workspace_id = ctx.unique_name("sim2real-tmh-")
    delay = 2.0
    for attempt in range(10):
        try:
            tm.create_workspace(workspaceId=workspace_id, s3Location=bucket_arn, role=workspace_role_arn, tags=_TAG)
            break
        except ClientError as exc:
            # the workspace role is refused until IAM has propagated it
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException") or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 15.0)

    def _drop_workspace(ws=workspace_id):
        tm.delete_workspace(workspaceId=ws)
        _wait_until(lambda: _workspace_gone(tm, ws), bool, "workspace deletion", 120)

    ctx.on_cleanup(_gone(_drop_workspace, "ResourceNotFoundException"))

    component_type_id = ctx.unique_name("sim2real.tmh.gauge.")
    connector = {"implementedBy": {"lambda": {"arn": function_arn}}}
    tm.create_component_type(
        workspaceId=workspace_id,
        componentTypeId=component_type_id,
        functions={"dataReader": connector, "dataWriter": connector},
        propertyDefinitions={
            _PROPERTY: {"dataType": {"type": "DOUBLE"}, "isTimeSeries": True, "isStoredExternally": True}
        },
        tags=_TAG,
    )
    ctx.on_cleanup(lambda ct=component_type_id: _delete_and_wait(
        lambda: tm.delete_component_type(workspaceId=workspace_id, componentTypeId=ct),
        lambda: tm.get_component_type(workspaceId=workspace_id, componentTypeId=ct), 120))
    state = _wait_until(
        lambda: _state_or_gone(lambda: tm.get_component_type(workspaceId=workspace_id, componentTypeId=component_type_id)),
        lambda s: s in ("ACTIVE", "ERROR"), "component type ACTIVE", 90)
    assert state == "ACTIVE", f"component type settled in {state!r}, expected 'ACTIVE'"

    entity_id = tm.create_entity(
        workspaceId=workspace_id,
        entityName=ctx.unique_name("sim2real-tmh-tank-"),
        components={_COMPONENT: {"componentTypeId": component_type_id}},
        tags=_TAG,
    )["entityId"]
    # no entityId was supplied, so TwinMaker generates one: a lowercase UUID
    assert isinstance(entity_id, str) and _GENERATED_ID.fullmatch(entity_id), (
        f"generated entityId is not a lowercase UUID: {type(entity_id).__name__} of length {len(str(entity_id))}"
    )
    ctx.on_cleanup(lambda eid=entity_id: _delete_and_wait(
        lambda: tm.delete_entity(workspaceId=workspace_id, entityId=eid),
        lambda: tm.get_entity(workspaceId=workspace_id, entityId=eid), 120))
    state = _wait_until(
        lambda: _state_or_gone(lambda: tm.get_entity(workspaceId=workspace_id, entityId=entity_id)),
        lambda s: s in ("ACTIVE", "ERROR"), "entity ACTIVE", 90)
    assert state == "ACTIVE", f"entity settled in {state!r}, expected 'ACTIVE'"

    # five points a minute apart, written out of time order in one batch
    base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=30)
    written = {base + timedelta(minutes=i): 10.5 * (i + 1) for i in range(5)}
    in_time_order = sorted(written)
    shuffled = [in_time_order[i] for i in (3, 0, 4, 1, 2)]
    ref = {"entityId": entity_id, "componentName": _COMPONENT, "propertyName": _PROPERTY}
    put = tm.batch_put_property_values(
        workspaceId=workspace_id,
        entries=[{
            "entityPropertyReference": ref,
            "propertyValues": [{"time": _iso(t), "value": {"doubleValue": written[t]}} for t in shuffled],
        }],
    )
    assert put["errorEntries"] == [], f"BatchPutPropertyValues reported entry errors: {put['errorEntries']!r}"

    scope = {
        "workspaceId": workspace_id, "entityId": entity_id, "componentName": _COMPONENT,
        "startTime": _iso(base - timedelta(minutes=1)), "endTime": _iso(base + timedelta(minutes=10)),
    }
    ascending = sorted(written.items())
    full = _wait_until(
        lambda: _values(tm.get_property_value_history(selectedProperties=[_PROPERTY], maxResults=25,
                                                      orderByTime="ASCENDING", **scope)),
        lambda vals: len(vals) >= len(ascending), "the written history", 60)
    assert full == ascending, f"single-page ASCENDING history {full!r} != written {ascending!r}"

    up = _walk(tm, scope, "ASCENDING")
    assert [len(vals) for vals, _ in up] == [2, 2, 1], f"ASCENDING page sizes {[len(v) for v, _ in up]!r}"
    assert [p for vals, _ in up for p in vals] == ascending, f"ASCENDING pages {up!r} != written {ascending!r}"
    down = _walk(tm, scope, "DESCENDING")
    assert [p for vals, _ in down for p in vals] == ascending[::-1], f"DESCENDING pages {down!r}"

    issued = up[0][1]
    assert isinstance(issued, str) and 0 < len(issued) <= 17880 and _TOKEN_TEXT.fullmatch(issued), (
        f"issued nextToken is not a non-empty token of at most 17880 printable non-space characters: "
        f"{type(issued).__name__} of length {len(str(issued))}"
    )
    raw = f"{_RAW_TOKEN_PREFIX}{_PAGE}"
    assert issued != raw and raw not in issued, "the client token carries the connector's token in the clear"

    # the connector's own token for page two, never issued by the API, is refused
    got = _refusal(lambda: _history(tm, scope, orderByTime="ASCENDING", nextToken=raw))
    expected = ("ValidationException", f"Pagination token provided is invalid: {raw}")
    assert got == expected, f"unissued token answered {got!r}, expected {expected!r}"

    # the issued token for the same page still returns page two
    again = _values(_history(tm, scope, orderByTime="ASCENDING", nextToken=issued))
    assert again == ascending[2:4], f"issued token re-read returned {again!r}, expected {ascending[2:4]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
