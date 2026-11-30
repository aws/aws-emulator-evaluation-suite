"""get-property-value-history-pages-connector-series-without-repeat-or-loss."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-property-value-history-pages-connector-series-without-repeat-or-loss"
GROUP = "data-plane"
SERVICES = ["iottwinmaker"]

_SERIES_LEN = 7
_PAGE = 3
_STEP_S = 60

# The reader serves _SERIES_LEN points, one every _STEP_S seconds after the requested start,
# paged by a plain decimal offset it hands back as its nextToken.
_READER_SOURCE = f"""
from datetime import datetime, timedelta


def handler(event, context):
    start = datetime.fromisoformat(event["startTime"].replace("Z", "+00:00"))
    points = []
    for i in range({_SERIES_LEN}):
        at = start + timedelta(seconds={_STEP_S} * (i + 1))
        points.append({{"time": at.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "value": {{"doubleValue": i * 2.5}}}})
    if event.get("orderByTime") == "DESCENDING":
        points.reverse()
    offset = int(event.get("nextToken") or 0)
    size = int(event.get("maxResults") or 25)
    out = {{
        "propertyValues": [
            {{
                "entityPropertyReference": {{
                    "entityId": event["entityId"],
                    "componentName": event["componentName"],
                    "propertyName": name,
                }},
                "values": points[offset:offset + size],
            }}
            for name in event["selectedProperties"]
        ]
    }}
    if offset + size < len(points):
        out["nextToken"] = str(offset + size)
    return out
"""


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_gone(read, what, budget_s=300.0):
    """Poll ``read()`` until it raises ResourceNotFoundException."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still present after {budget_s}s")
        time.sleep(2)


def _until_state(read, want, what, budget_s=120.0):
    """Poll ``read()`` until its status.state is ``want``; ERROR ends the wait as a failure."""
    deadline = time.monotonic() + budget_s
    while True:
        resp = read()
        state = resp["status"]["state"]
        if state == want:
            return resp
        if state == "ERROR" or time.monotonic() > deadline:
            raise AssertionError(f"{what} reached {state!r}, not {want!r}: {resp['status']!r}")
        time.sleep(2)


def _bucket(ctx):
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-twin-pg-").lower()
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def drop():
        listing = s3.list_objects_v2(Bucket=name).get("Contents", [])
        for obj in listing:
            s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _role(ctx, principal, inline=None):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-twin-pg-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop():
        for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=pol)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(drop, "NoSuchEntity"))
    if inline:
        iam.put_role_policy(RoleName=name, PolicyName="twin-access", PolicyDocument=json.dumps(inline))
    return arn


def _reader_function(ctx):
    """A Python reader whose role grants nothing, so it writes no logs."""
    lam = ctx.client("lambda")
    role_arn = _role(ctx, "lambda.amazonaws.com")
    name = ctx.unique_name("sim2real-twin-pg-reader-")[:64]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("reader.py", _READER_SOURCE)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="reader.handler",
                Code={"ZipFile": buf.getvalue()},
                Timeout=10,
                MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # a role created moments ago may not yet be assumable by Lambda
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _workspace(ctx, bucket, function_arn):
    tm = ctx.client("iottwinmaker")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetBucket*", "s3:GetObject", "s3:ListBucket", "s3:PutObject", "s3:DeleteObject"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": function_arn},
        ],
    }
    role_arn = _role(ctx, "iottwinmaker.amazonaws.com", policy)
    ws = ctx.unique_name("sim2real-twin-pg-")
    for attempt in range(10):
        try:
            tm.create_workspace(
                workspaceId=ws,
                s3Location=f"arn:aws:s3:::{bucket}",
                role=role_arn,
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # the workspace role is checked as soon as it is named; IAM may still be propagating it
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))

    def drop():
        tm.delete_workspace(workspaceId=ws)
        _until_gone(lambda: tm.get_workspace(workspaceId=ws), f"workspace {ws}")

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    return ws


def _iso(at):
    return at.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _parse(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetPropertyValueHistory pages a connector's series by maxResults; following each opaque
    nextToken yields every point exactly once, in time order, and the last page has no token.

    Reference: https://docs.aws.amazon.com/iot-twinmaker/latest/guide/time-series-data-connectors.html
    """
    tm = ctx.client("iottwinmaker")
    bucket = _bucket(ctx)
    reader_arn = _reader_function(ctx)
    ws = _workspace(ctx, bucket, reader_arn)

    ct = ctx.unique_name("sim2real.twin.pg.")
    tm.create_component_type(
        workspaceId=ws,
        componentTypeId=ct,
        functions={"dataReader": {"implementedBy": {"lambda": {"arn": reader_arn}}}},
        propertyDefinitions={
            "Flow": {"dataType": {"type": "DOUBLE"}, "isTimeSeries": True, "isStoredExternally": True}
        },
    )

    def drop_ct():
        tm.delete_component_type(workspaceId=ws, componentTypeId=ct)
        _until_gone(lambda: tm.get_component_type(workspaceId=ws, componentTypeId=ct), f"component type {ct}")

    ctx.on_cleanup(_teardown(drop_ct, "ResourceNotFoundException"))
    _until_state(lambda: tm.get_component_type(workspaceId=ws, componentTypeId=ct), "ACTIVE", "component type")

    entity_id = tm.create_entity(
        workspaceId=ws,
        entityName=ctx.unique_name("sim2real-twin-pg-meter-"),
        components={"Meter": {"componentTypeId": ct}},
    )["entityId"]

    def drop_entity():
        tm.delete_entity(workspaceId=ws, entityId=entity_id, isRecursive=True)
        _until_gone(lambda: tm.get_entity(workspaceId=ws, entityId=entity_id), "entity")

    ctx.on_cleanup(_teardown(drop_entity, "ResourceNotFoundException"))
    _until_state(lambda: tm.get_entity(workspaceId=ws, entityId=entity_id), "ACTIVE", "entity")

    start = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=1)
    query = {
        "workspaceId": ws,
        "entityId": entity_id,
        "componentName": "Meter",
        "selectedProperties": ["Flow"],
        "startTime": _iso(start),
        "endTime": _iso(start + timedelta(hours=1)),
        "orderByTime": "ASCENDING",
        "maxResults": _PAGE,
    }

    def first_page():
        for attempt in range(10):
            try:
                return tm.get_property_value_history(**query)
            except ClientError as exc:
                # the workspace role's invoke grant may still be propagating to the service
                if exc.response["Error"]["Code"] != "ConnectorFailureException" or attempt == 9:
                    raise
                time.sleep(min(2 ** attempt, 10))

    pages = [first_page()]
    while pages[-1].get("nextToken"):
        assert len(pages) <= _SERIES_LEN, f"paging did not end after {len(pages)} pages"
        pages.append(tm.get_property_value_history(**query, nextToken=pages[-1]["nextToken"]))

    sizes = [sum(len(pv["values"]) for pv in p["propertyValues"]) for p in pages]
    assert sizes == [3, 3, 1], f"page sizes were {sizes!r}, expected [3, 3, 1] for 7 points at maxResults 3"

    tokens = [p["nextToken"] for p in pages[:-1]]
    raw = [str(_PAGE), str(2 * _PAGE)]
    assert all(t not in raw for t in tokens), (
        f"a page token came back as the connector's plain offset {raw!r}; the service hands out its own token"
    )
    assert len(set(tokens)) == len(tokens), f"two pages returned the same nextToken ({len(tokens)} tokens)"

    refs = {
        (pv["entityPropertyReference"]["entityId"], pv["entityPropertyReference"]["propertyName"])
        for p in pages
        for pv in p["propertyValues"]
    }
    assert refs == {(entity_id, "Flow")}, f"pages referenced {sorted(refs)!r}, expected only this entity's Flow"

    got = [(_parse(v["time"]), v["value"]["doubleValue"]) for p in pages for pv in p["propertyValues"] for v in pv["values"]]
    want = [(start + timedelta(seconds=_STEP_S * (i + 1)), i * 2.5) for i in range(_SERIES_LEN)]
    assert got == want, f"the joined pages held {got!r}, expected every point once in time order: {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
