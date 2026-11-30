"""cfn-lambda-url-cors-origin-over-253-chars-update-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-url-cors-origin-over-253-chars-update-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

# A stack operation on a function, a role and a URL settles in seconds to a few minutes.
_STACK_WAIT_S = 600.0
_HANDLER = "def handler(event, context):\n    return {'statusCode': 200, 'body': 'url'}\n"


def _origin(total: int) -> str:
    """An https origin under example.com exactly ``total`` characters long, in DNS-sized labels."""
    room = total - len("https://") - len(".example.com")
    # Every 61st character is a dot, so no label runs past 60 characters.
    host = "".join("." if i % 61 == 60 else "o" for i in range(room)).strip(".")
    host = host.ljust(room, "o")
    origin = f"https://{host}.example.com"
    assert len(origin) == total, f"built a {len(origin)}-character origin, wanted {total}"
    return origin


def _body(function_name: str, origin: str) -> str:
    """Execution role, a zip function and its AWS_IAM URL whose CORS allows ``origin``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Runner": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Fn": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": function_name, "Runtime": "python3.13",
                "Handler": "index.handler", "Role": {"Fn::GetAtt": ["Runner", "Arn"]},
                "Code": {"ZipFile": _HANDLER}}},
            "Url": {"Type": "AWS::Lambda::Url", "Properties": {
                "TargetFunctionArn": {"Fn::GetAtt": ["Fn", "Arn"]}, "AuthType": "AWS_IAM",
                "Cors": {"AllowOrigins": [origin], "AllowMethods": ["GET"]}}},
        },
    })


def _status(cfn, stack_id: str) -> str:
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _settled(cfn, stack_id: str) -> str:
    """The first stack status with no operation in progress; raises once the wait runs out."""
    stop = time.monotonic() + _STACK_WAIT_S
    while True:
        status = _status(cfn, stack_id)
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {status!r} after {_STACK_WAIT_S:.0f}s")
        time.sleep(3)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; any other end raises."""
    if _settled(cfn, stack_id) == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    final = _settled(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _validation_errors(cfn, stack_id: str) -> list[tuple]:
    """(logical id, validation, status, failure mode, path) of every VALIDATION_ERROR event."""
    rows, kw = [], {"StackName": stack_id}
    while True:
        page = cfn.describe_events(**kw)
        rows += [(e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
                  e.get("ValidationFailureMode"), e.get("ValidationPath"))
                 for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"]
        if not page.get("NextToken"):
            return sorted(rows)
        kw["NextToken"] = page["NextToken"]


def _url_events_since(cfn, stack_id: str, seen: int) -> list[tuple]:
    """(status, reason) of the Url resource's stack events after the first ``seen`` ones."""
    events = [e for p in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id)
              for e in p["StackEvents"]][::-1]
    return [(e["ResourceStatus"], e.get("ResourceStatusReason"))
            for e in events[seen:] if e["LogicalResourceId"] == "Url"]


def _event_count(cfn, stack_id: str) -> int:
    return sum(len(p["StackEvents"])
               for p in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id))


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A function URL's CORS origin may be 253 characters; a stack update to a 254-character origin
    fails property validation on that origin and leaves the deployed URL's CORS untouched.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    stack = ctx.unique_name("sim2real-xsvc-urlorigin-")
    function_name = ctx.unique_name("sim2real-xsvc-urlorigin-fn-")
    at_limit, past_limit = _origin(253), _origin(254)

    stack_id = cfn.create_stack(StackName=stack, TemplateBody=_body(function_name, at_limit),
                                Capabilities=["CAPABILITY_IAM"],
                                Tags=[{"Key": "sim2real", "Value": stack}])["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid))
    status = _settled(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack with a 253-character origin ended {status!r}"

    url = lam.get_function_url_config(FunctionName=function_name)
    got = (url["AuthType"], url["Cors"].get("AllowOrigins"))
    assert got == ("AWS_IAM", [at_limit]), (
        f"URL (AuthType, AllowOrigins) after create: {got[0]!r}, "
        f"{[len(o) for o in got[1] or []]!r}-character origins")

    # One character past the item limit: validation stops the update before the URL is touched.
    seen = _event_count(cfn, stack_id)
    cfn.update_stack(StackName=stack_id, TemplateBody=_body(function_name, past_limit),
                     Capabilities=["CAPABILITY_IAM"])
    status = _settled(cfn, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"update to a 254-character origin ended {status!r}"
    found = _validation_errors(cfn, stack_id)
    want = [("Url", "PROPERTY_VALIDATION", "FAILED", "FAIL",
             "/Resources/Url/Properties/Cors/AllowOrigins/0")]
    assert found == want, f"validation errors: expected {want!r}, got {found!r}"
    touched = _url_events_since(cfn, stack_id, seen)
    assert touched == [], f"the Url resource was acted on during the refused update: {touched!r}"

    after = lam.get_function_url_config(FunctionName=function_name)["Cors"].get("AllowOrigins")
    assert after == [at_limit], (
        f"URL origins after the refused update: {[len(o) for o in after or []]!r} characters, "
        f"expected the one 253-character origin")

    _remove_stack(cfn, stack_id)
    gone = _refusal(lambda: lam.get_function_url_config(FunctionName=function_name))
    want_gone = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert gone == want_gone, f"URL read after stack delete: expected {want_gone!r}, got {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
