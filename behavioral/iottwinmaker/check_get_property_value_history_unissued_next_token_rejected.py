"""get-property-value-history-unissued-next-token-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-property-value-history-unissued-next-token-rejected"
GROUP = "overly-permissive"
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


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetPropertyValueHistory refuses a nextToken it did not issue, even the connector's own plain
    offset, while the token it issued for the same query reads the next page.

    Reference: https://docs.aws.amazon.com/iot-twinmaker/latest/guide/time-series-data-connectors.html
    """
    tm = ctx.client("iottwinmaker")
    bucket = _bucket(ctx)
    reader_arn = _reader_function(ctx)
    ws = _workspace(ctx, bucket, reader_arn)

    ct = ctx.unique_name("sim2real.twin.tok.")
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
        entityName=ctx.unique_name("sim2real-twin-tok-meter-"),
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

    first = first_page()
    first_times = [_parse(v["time"]) for pv in first["propertyValues"] for v in pv["values"]]
    assert first_times == [start + timedelta(seconds=_STEP_S * (i + 1)) for i in range(_PAGE)], (
        f"the first page held {first_times!r}, expected the first {_PAGE} points"
    )
    issued = first.get("nextToken")
    assert issued, f"a {_SERIES_LEN}-point series at maxResults {_PAGE} returned no nextToken: {first!r}"

    # the connector's own plain offset for page two: a token the service never handed out
    forged = str(_PAGE)
    assert issued != forged, "the service handed out the connector's plain offset as its token"
    got = _refusal(lambda: tm.get_property_value_history(**query, nextToken=forged))
    assert got == ("ValidationException", f"Pagination token provided is invalid: {forged}"), f"an unissued nextToken gave {got!r}"

    second = tm.get_property_value_history(**query, nextToken=issued)
    second_times = [_parse(v["time"]) for pv in second["propertyValues"] for v in pv["values"]]
    want = [start + timedelta(seconds=_STEP_S * (i + 1)) for i in range(_PAGE, 2 * _PAGE)]
    assert second_times == want, f"the issued token read {second_times!r}, expected points 4-6 {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
