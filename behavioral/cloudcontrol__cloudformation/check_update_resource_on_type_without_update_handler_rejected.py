"""update-resource-on-type-without-update-handler-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-resource-on-type-without-update-handler-rejected"
GROUP = "cloudcontrol"
SERVICES = ["cloudcontrol", "cloudformation"]

_FILTER_TYPE = "AWS::LakeFormation::DataCellsFilter"
_CONTROL_TYPE = "AWS::Logs::LogGroup"
_PATCH = json.dumps([{"op": "replace", "path": "/Name", "value": "renamed"}])


def _handlers(cf, type_name: str) -> set:
    """The handler names the registry's schema for ``type_name`` declares."""
    described = cf.describe_type(Type="RESOURCE", TypeName=type_name)
    assert described["TypeName"] == type_name, f"the registry described {described['TypeName']!r}"
    return set(json.loads(described["Schema"]).get("handlers", {}))


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a call that answers raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused and answered {answer!r}")


def _drop_log_group(logs, name: str) -> None:
    """Delete the check's log group; only its not-found code means it is already gone."""
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _update_rows(cc, type_name: str, identifier: str) -> list:
    """Request tokens of the UPDATE requests Cloud Control lists for one resource."""
    pages = cc.get_paginator("list_resource_requests").paginate(
        ResourceRequestStatusFilter={"Operations": ["UPDATE"]})
    return [r.get("RequestToken") for page in pages for r in page["ResourceRequestStatusSummaries"]
            if r.get("TypeName") == type_name and r.get("Identifier") == identifier]


def _settled(cc, token: str, budget_s: float) -> dict:
    """Poll a resource request until it leaves PENDING and IN_PROGRESS; raise on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > deadline:
            raise AssertionError(f"update request still {event['OperationStatus']!r}")
        time.sleep(2)


def _assert_handler_not_found(message: str, type_name: str, identifier: dict) -> None:
    """The handler's NotFound message: fixed text around the identifier and a request token."""
    head = (f"{type_name} Handler returned status FAILED: Resource of type '{type_name}' "
            "with identifier '")
    tail = "' was not found. (HandlerErrorCode: NotFound, RequestToken: "
    assert message.startswith(head) and message.endswith(")") and tail in message, (
        f"not-found message for {type_name}: {message!r}")
    named, token = message[len(head):-1].rsplit(tail, 1)
    assert json.loads(named) == identifier, f"the message names {named!r}, expected {identifier!r}"
    assert len(token) == 36 and token.count("-") == 4, f"request token in the message: {token!r}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateResource on a type whose registry schema declares no update handler is refused with
    UnsupportedActionException, while GetResource on the same identifier reaches the read handler.
    """
    cf = ctx.client("cloudformation")
    cc = ctx.client("cloudcontrol")

    filter_handlers = _handlers(cf, _FILTER_TYPE)
    assert {"create", "read", "delete", "list"} <= filter_handlers, (
        f"{_FILTER_TYPE} schema handlers are {sorted(filter_handlers)!r}")
    assert "update" not in filter_handlers, (
        f"{_FILTER_TYPE} schema declares an update handler: {sorted(filter_handlers)!r}")
    control_handlers = _handlers(cf, _CONTROL_TYPE)
    assert "update" in control_handlers, (
        f"{_CONTROL_TYPE} schema handlers are {sorted(control_handlers)!r}")

    database = ctx.unique_name("sim2real_xsvc_db_").lower().replace("-", "_")
    table = ctx.unique_name("sim2real_xsvc_tbl_").lower().replace("-", "_")
    name = ctx.unique_name("sim2real-xsvc-cells-")
    identifier = f"{ctx.account}|{database}|{table}|{name}"

    # The read handler runs for this identifier and reports that no such filter exists.
    read = _refusal(lambda: cc.get_resource(TypeName=_FILTER_TYPE, Identifier=identifier))
    assert read[0] == "ResourceNotFoundException", f"GetResource on the absent filter: {read!r}"
    _assert_handler_not_found(read[1], _FILTER_TYPE, {
        "/properties/TableCatalogId": ctx.account, "/properties/DatabaseName": database,
        "/properties/TableName": table, "/properties/Name": name})

    # A type with an update handler takes the same patch request as far as its handler.
    group = ctx.unique_name("sim2real-xsvc-nolg-")
    control = _refusal(lambda: cc.update_resource(
        TypeName=_CONTROL_TYPE, Identifier=group, PatchDocument=_PATCH))
    assert control[0] == "ResourceNotFoundException", (
        f"UpdateResource on an absent log group: {control!r}")
    _assert_handler_not_found(control[1], _CONTROL_TYPE, {"/properties/LogGroupName": group})

    refused = _refusal(lambda: cc.update_resource(
        TypeName=_FILTER_TYPE, Identifier=identifier, PatchDocument=_PATCH))
    assert refused == ("UnsupportedActionException",
                       f"Resource type {_FILTER_TYPE} does not support UPDATE action"), (
        f"UpdateResource on {_FILTER_TYPE}: {refused!r}")

    # An accepted update on a real log group is listed as an UPDATE request for that group.
    logs = ctx.client("logs")
    real = ctx.unique_name("sim2real-xsvc-cclg-")
    logs.create_log_group(logGroupName=real, tags={"sim2real": real})
    ctx.on_cleanup(lambda: _drop_log_group(logs, real))
    token = cc.update_resource(TypeName=_CONTROL_TYPE, Identifier=real, PatchDocument=json.dumps(
        [{"op": "add", "path": "/RetentionInDays", "value": 1}]))["ProgressEvent"]["RequestToken"]
    settled = _settled(cc, token, 120.0)
    assert (settled["OperationStatus"], settled.get("Identifier")) == ("SUCCESS", real), (
        f"the log group update ended {settled!r}")
    kept = [g.get("retentionInDays") for g in
            logs.describe_log_groups(logGroupNamePrefix=real)["logGroups"]
            if g["logGroupName"] == real]
    assert kept == [1], f"CloudWatch Logs reads the patched group's retention as {kept!r}"
    listed = _update_rows(cc, _CONTROL_TYPE, real)
    assert listed == [token], f"UPDATE requests listed for the patched group: {listed!r}"

    # The same listing holds no request for the refused update.
    mine = _update_rows(cc, _FILTER_TYPE, identifier)
    assert mine == [], f"the refused update left request rows: {mine!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
