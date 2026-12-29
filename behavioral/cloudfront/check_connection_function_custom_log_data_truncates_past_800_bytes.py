"""connection-function-custom-log-data-truncates-past-800-bytes."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connection-function-custom-log-data-truncates-past-800-bytes"
GROUP = "limits"
SERVICES = ["cloudfront"]

_RUNTIME = "cloudfront-js-2.0"
_FUNCTION_ID = re.compile(r"cf_[A-Za-z0-9]{1,61}")  # cf_ and alphanumerics, 64 at most
_LIMIT = 800
_ACCENT = "\u00e9"  # two bytes in UTF-8

# The last octet of the test connection's client IP picks the custom data the function logs.
_SOURCE = (
    "function connectionHandler(connection) {\n"
    "    var octet = connection.clientIp.split('.')[3];\n"
    "    var data = {\n"
    "        '11': 'a'.repeat(800),\n"
    "        '12': 'a'.repeat(801),\n"
    "        '13': 'a'.repeat(798) + '\\u00e9',\n"
    "        '14': 'a'.repeat(799) + '\\u00e9',\n"
    "    }[octet];\n"
    "    connection.logCustomData(data);\n"
    "    connection.allow();\n"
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
    """A connection function's logCustomData keeps up to 800 bytes of UTF-8 and truncates longer
    data at the last whole character within 800 bytes, never splitting a multi-byte character."""
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-cflog")
    created = cf.create_connection_function(
        Name=name,
        ConnectionFunctionConfig={"Comment": "logs sized custom data", "Runtime": _RUNTIME},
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
    etag = created["ETag"]

    cases = (
        ("11", "a" * _LIMIT, "a" * _LIMIT),
        ("12", "a" * (_LIMIT + 1), "a" * _LIMIT),
        ("13", "a" * (_LIMIT - 2) + _ACCENT, "a" * (_LIMIT - 2) + _ACCENT),
        ("14", "a" * (_LIMIT - 1) + _ACCENT, "a" * (_LIMIT - 1)),
    )
    for octet, logged, kept in cases:
        event = json.dumps({"clientIp": f"192.0.2.{octet}"}).encode()
        result = cf.test_connection_function(
            Id=fn_id, IfMatch=etag, ConnectionObject=event, Stage="DEVELOPMENT"
        )["ConnectionFunctionTestResult"]
        error = result.get("ConnectionFunctionErrorMessage", "")
        assert error == "", f"logging {len(logged.encode())} bytes raised {error!r}"
        output = json.loads(result["ConnectionFunctionOutput"])
        got = output.get("customLogData")
        assert output.get("connectionStatus") == "ALLOWED", (
            f"logging {len(logged.encode())} bytes changed the decision: {output!r}"
        )
        assert got == kept, (
            f"logging {len(logged.encode())} bytes kept {len((got or '').encode())} bytes ending "
            f"{(got or '')[-3:]!r}, expected {len(kept.encode())} bytes ending {kept[-3:]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
