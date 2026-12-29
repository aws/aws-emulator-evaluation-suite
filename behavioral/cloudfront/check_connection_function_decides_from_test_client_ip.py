"""connection-function-decides-from-test-client-ip."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connection-function-decides-from-test-client-ip"
GROUP = "state-machine"
SERVICES = ["cloudfront"]

_RUNTIME = "cloudfront-js-2.0"
_FUNCTION_ID = re.compile(r"cf_[A-Za-z0-9]{1,61}")  # cf_ and alphanumerics, 64 at most
_BLOCKED_PREFIX = "198.51.100."

# Denies a client in 198.51.100.0/24 and allows every other one, recording the IP it judged.
_SOURCE = (
    "function connectionHandler(connection) {\n"
    "    var ip = connection.clientIp;\n"
    "    if (ip.indexOf('198.51.100.') === 0) {\n"
    "        connection.logCustomData('refused ' + ip);\n"
    "        connection.deny();\n"
    "    } else {\n"
    "        connection.logCustomData('admitted ' + ip);\n"
    "        connection.allow();\n"
    "    }\n"
    "}\n"
).encode()


def _delete_function(cf, fn_id: str) -> None:
    """Delete the function under its current ETag; gone already is fine."""
    try:
        etag = cf.describe_connection_function(Identifier=fn_id)["ETag"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityNotFound":
            return
        raise
    cf.delete_connection_function(Id=fn_id, IfMatch=etag)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A connection function under test reads the clientIp of the test connection object: one
    function denies an address in a blocked range and allows another, logging the IP it judged.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/write-connection-function-code.html
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-cfip")
    created = cf.create_connection_function(
        Name=name,
        ConnectionFunctionConfig={"Comment": "judges the client address", "Runtime": _RUNTIME},
        ConnectionFunctionCode=_SOURCE,
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )
    summary = created["ConnectionFunctionSummary"]
    fn_id = summary["Id"]
    ctx.on_cleanup(lambda i=fn_id: _delete_function(cf, i))
    assert isinstance(fn_id, str) and _FUNCTION_ID.fullmatch(fn_id), (
        f"create returned an Id that is not cf_<alphanumerics>: {fn_id!r}"
    )
    assert (summary["Name"], summary["Stage"]) == (name, "DEVELOPMENT"), (
        f"create echoed Name/Stage {(summary['Name'], summary['Stage'])!r}"
    )
    assert isinstance(created["ETag"], str) and created["ETag"], (
        f"create returned ETag {created['ETag']!r}"
    )

    verdicts = {}
    for ip in ("192.0.2.30", f"{_BLOCKED_PREFIX}30", "203.0.113.30"):
        event = json.dumps({"clientIp": ip}).encode()
        result = cf.test_connection_function(
            Id=fn_id, IfMatch=created["ETag"], ConnectionObject=event, Stage="DEVELOPMENT"
        )["ConnectionFunctionTestResult"]
        error = result.get("ConnectionFunctionErrorMessage", "")
        assert error == "", f"judging {ip} raised {error!r}"
        verdicts[ip] = json.loads(result["ConnectionFunctionOutput"])

    expected = {
        "192.0.2.30": {"connectionStatus": "ALLOWED", "customLogData": "admitted 192.0.2.30"},
        f"{_BLOCKED_PREFIX}30": {
            "connectionStatus": "DENIED",
            "customLogData": f"refused {_BLOCKED_PREFIX}30",
        },
        "203.0.113.30": {"connectionStatus": "ALLOWED", "customLogData": "admitted 203.0.113.30"},
    }
    assert verdicts == expected, f"the function's verdicts were {verdicts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
