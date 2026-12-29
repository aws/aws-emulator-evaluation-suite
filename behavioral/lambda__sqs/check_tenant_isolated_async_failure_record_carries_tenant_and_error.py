"""tenant-isolated-async-failure-record-carries-tenant-and-error."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tenant-isolated-async-failure-record-carries-tenant-and-error"
GROUP = "tenant-isolation"
SERVICES = ["lambda", "sqs"]

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_SEND_POLICY = "failure-destination"
_SOURCE = (
    "class LedgerRejected(Exception):\n"
    "    pass\n"
    "def handler(event, context):\n"
    "    raise LedgerRejected('declined ' + event['mark'] + ' for ' + str(context.tenant_id))\n"
)
_TENANTS = ("tenant-c", "tenant-d")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shaped(pattern: str, value, what: str) -> str:
    """Return ``value`` once it matches the documented form ``pattern`` in full."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} does not have its documented form: {value!r}"
    )
    return value


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _left(ctx, cap: float, reserve: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - reserve))


def _remove_role(iam, role: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=_SEND_POLICY)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _until_active(lam, name: str, budget: float) -> None:
    deadline = time.monotonic() + budget
    while True:
        state = lam.get_function_configuration(FunctionName=name).get("State")
        if state == "Active":
            return
        assert state == "Pending", f"function reached State {state!r}, expected Active"
        if time.monotonic() > deadline:
            raise AssertionError(f"function still {state!r} after {budget:.0f}s")
        time.sleep(2)


def _collect(sqs, url: str, marks: set[str], budget: float) -> dict[str, dict]:
    """Failure records by the mark they answer, until every mark has one; duplicates collapse."""
    found: dict[str, dict] = {}
    deadline = time.monotonic() + budget
    while not marks <= set(found):
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                       WaitTimeSeconds=5).get("Messages", []):
            record = json.loads(msg["Body"])
            found.setdefault(record["requestPayload"]["mark"], record)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if time.monotonic() > deadline:
            raise AssertionError(
                f"failure records arrived for {sorted(found)!r} of {sorted(marks)!r} in {budget:.0f}s"
            )
    return found


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """When a PER_TENANT function throws on an async invoke, its OnFailure record names the
    invoke's TenantId in requestContext.tenantId and carries the error the handler raised for it.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html
    """
    lam, iam, sqs = ctx.client("lambda"), ctx.client("iam"), ctx.client("sqs")

    queue = ctx.unique_name("sim2real-tifail-q-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK},
                           Attributes={"VisibilityTimeout": "120"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    region, account = re.escape(ctx.region), re.escape(ctx.account)
    queue_arn = _shaped(
        rf"arn:[^:]+:sqs:{region}:{account}:{re.escape(queue)}",
        sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"].get(
            "QueueArn"),
        "QueueArn",
    )

    role = ctx.unique_name("sim2real-tifail-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_ASSUME,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _remove_role(iam, r), "NoSuchEntity"))
    _shaped(rf"arn:[^:]+:iam::{account}:role/{re.escape(role)}", role_arn, "role Arn")
    iam.put_role_policy(RoleName=role, PolicyName=_SEND_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }))

    fn = ctx.unique_name("sim2real-tifail-fn-")
    fn_arn = None
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="app.handler", Role=role_arn,
                Code={"ZipFile": _package()}, Timeout=10, Tags={"sim2real": CHECK},
                TenancyConfig={"TenantIsolationMode": "PER_TENANT"},
            )["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))  # IAM propagation of the new role
    assert fn_arn is not None, "the execution role never became assumable by Lambda"
    ctx.on_cleanup(_teardown(lambda n=fn: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    _shaped(rf"arn:[^:]+:lambda:{region}:{account}:function:{re.escape(fn)}", fn_arn, "FunctionArn")
    _until_active(lam, fn, _left(ctx, 120.0, 180.0))

    lam.put_function_event_invoke_config(
        FunctionName=fn, MaximumRetryAttempts=0,
        DestinationConfig={"OnFailure": {"Destination": queue_arn}},
    )
    ctx.on_cleanup(_teardown(lambda n=fn: lam.delete_function_event_invoke_config(FunctionName=n),
                             "ResourceNotFoundException"))
    stored = lam.get_function_event_invoke_config(FunctionName=fn)["DestinationConfig"]
    assert stored["OnFailure"] == {"Destination": queue_arn}, f"OnFailure read back {stored!r}"

    marks = {}
    for tenant in _TENANTS:
        mark = ctx.unique_name(f"{tenant}-")
        accepted = lam.invoke(FunctionName=fn, InvocationType="Event", TenantId=tenant,
                              Payload=json.dumps({"mark": mark}).encode())
        assert accepted["StatusCode"] == 202, f"Event invoke for {tenant!r}: {accepted['StatusCode']!r}"
        marks[mark] = tenant

    records = _collect(sqs, url, set(marks), _left(ctx, 180.0, 90.0))
    request_ids = set()
    for mark, tenant in marks.items():
        record = records[mark]
        context = record["requestContext"]
        assert context["condition"] == "RetriesExhausted", f"{tenant!r} record condition {context!r}"
        assert context.get("tenantId") == tenant, (
            f"record for {tenant!r} carried requestContext.tenantId {context.get('tenantId')!r}"
        )
        assert set(context) == {"requestId", "functionArn", "condition",
                                "approximateInvokeCount", "tenantId"}, (
            f"{tenant!r} record requestContext keys {sorted(context)!r}"
        )
        request_ids.add(_shaped(_UUID, context["requestId"], f"{tenant!r} record requestId"))
        # MaximumRetryAttempts=0: the one failed attempt is the only one.
        assert context["approximateInvokeCount"] == 1, (
            f"{tenant!r} record approximateInvokeCount {context['approximateInvokeCount']!r}"
        )
        assert context["functionArn"] == f"{fn_arn}:$LATEST", (
            f"{tenant!r} record names function {context['functionArn']!r}"
        )
        assert record["responseContext"] == {
            "statusCode": 200, "executedVersion": "$LATEST", "functionError": "Unhandled",
        }, f"{tenant!r} record responseContext {record['responseContext']!r}"
        error = record["responsePayload"]
        assert error.get("errorType") == "LedgerRejected", f"{tenant!r} record error {error!r}"
        assert error.get("errorMessage") == f"declined {mark} for {tenant}", (
            f"{tenant!r} record errorMessage {error.get('errorMessage')!r}"
        )
    assert len(request_ids) == len(marks), (
        f"{len(marks)} invokes yielded {len(request_ids)} distinct record requestIds"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
