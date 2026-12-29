"""connection-function-memory-cap-refuses-oversized-buffer."""

from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connection-function-memory-cap-refuses-oversized-buffer"
GROUP = "function-limits"
SERVICES = ["cloudfront"]

# The last octet of the client address says how many 256 KiB blocks the handler holds.
_SRC = """function connectionHandler(connection) {
    var blocks = parseInt(connection.clientIp.split('.')[3], 10);
    var held = 'c'.repeat(blocks * 262144);
    connection.logCustomData('held=' + held.length);
    connection.allow();
}
"""
_BLOCK = 262144
_SMALL_BLOCKS = 1   # 256 KiB, an eighth of the 2 MB cap
_LARGE_BLOCKS = 12  # 3 MiB, half again over the cap
_MEMORY_ERROR = ("The Connection function associated with the CloudFront distribution is invalid "
                 "or could not run. MemoryError")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _connection(blocks: int) -> bytes:
    return json.dumps({"clientIp": f"192.0.2.{blocks}", "endpoint": "example.cloudfront.net",
                       "connectionId": "sim2real-memory-cap"}).encode("utf-8")


def _test(cf, fn_id: str, etag: str, blocks: int) -> dict:
    res = cf.test_connection_function(Id=fn_id, IfMatch=etag, Stage="DEVELOPMENT",
                                      ConnectionObject=_connection(blocks))
    return res["ConnectionFunctionTestResult"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Connection Function holding a buffer well under its 2 MB memory cap allows the connection;
    one holding more than 2 MB fails with MemoryError and no decision, and the small case still runs.
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-cf-cmem-")
    created = cf.create_connection_function(
        Name=name,
        ConnectionFunctionConfig={"Comment": "sim2real memory cap", "Runtime": "cloudfront-js-2.0"},
        ConnectionFunctionCode=_SRC.encode("utf-8"),
    )
    fn_id = created["ConnectionFunctionSummary"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: cf.delete_connection_function(
            Id=fn_id, IfMatch=cf.get_connection_function(Identifier=fn_id)["ETag"]),
        "EntityNotFound"))
    assert re.fullmatch(r"cf_[A-Za-z0-9]+", fn_id), f"the connection function has Id {fn_id!r}"
    etag = created["ETag"]
    assert isinstance(etag, str) and etag, f"the create returned ETag {etag!r}"

    small = _test(cf, fn_id, etag, _SMALL_BLOCKS)
    assert small.get("ConnectionFunctionErrorMessage") == "", (
        f"a 256 KiB buffer failed: {small.get('ConnectionFunctionErrorMessage')!r}")
    out = json.loads(small["ConnectionFunctionOutput"])
    assert out == {"connectionStatus": "ALLOWED",
                   "customLogData": f"held={_SMALL_BLOCKS * _BLOCK}"}, (
        f"the 256 KiB run returned {out!r}")

    large = _test(cf, fn_id, etag, _LARGE_BLOCKS)
    assert large.get("ConnectionFunctionErrorMessage") == _MEMORY_ERROR, (
        f"a 3 MiB buffer gave error {large.get('ConnectionFunctionErrorMessage')!r}, "
        f"output {large.get('ConnectionFunctionOutput')!r}")
    failed = json.loads(large["ConnectionFunctionOutput"])
    assert failed == {"customLogData": ""}, f"the failed run returned {failed!r}"

    again = _test(cf, fn_id, etag, _SMALL_BLOCKS)
    assert again.get("ConnectionFunctionErrorMessage") == "", (
        f"after the memory failure a 256 KiB buffer failed: "
        f"{again.get('ConnectionFunctionErrorMessage')!r}")
    assert json.loads(again["ConnectionFunctionOutput"])["connectionStatus"] == "ALLOWED", (
        f"after the memory failure the decision was {again['ConnectionFunctionOutput']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
