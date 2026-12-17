"""list-transformers-item-agrees-with-get-transformer."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-transformers-item-agrees-with-get-transformer"
GROUP = "listing"
SERVICES = ["b2bi"]

_SHARED = (
    "createdAt", "ediType", "fileFormat", "inputConversion", "mapping", "mappingTemplate",
    "modifiedAt", "name", "outputConversion", "sampleDocument", "sampleDocuments", "status",
    "transformerId",
)
_TEMPLATE = '{"poNumber": interchanges[0].groups[0].transactions[0].segments[2].elements[1]}'


def _entry(b2bi, transformer_id: str):
    """The ListTransformers entry for ``transformer_id`` across all pages, or None."""
    for page in b2bi.get_paginator("list_transformers").paginate():
        for item in page["transformers"]:
            if item["transformerId"] == transformer_id:
                return item
    return None


def _gone_ok(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Once a transformer is activated, its ListTransformers entry carries the same input
    conversion, mapping, status and timestamps as GetTransformer reports for it."""
    b2bi = ctx.client("b2bi")
    name = ctx.unique_name("sim2real-b2bi-lt-")
    conversion = {
        "fromFormat": "X12",
        "formatOptions": {"x12": {"transactionSet": "X12_810", "version": "VERSION_5010"}},
    }
    mapping = {"templateLanguage": "JSONATA", "template": _TEMPLATE}
    made = b2bi.create_transformer(
        name=name,
        inputConversion=conversion,
        mapping=mapping,
        tags=[{"Key": "sim2real", "Value": "list-transformers-agree"}],
    )
    tid = made["transformerId"]
    ctx.on_cleanup(_gone_ok(lambda: b2bi.delete_transformer(transformerId=tid)))
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", tid), f"transformerId has shape {tid!r}"
    assert made["status"] == "inactive", f"a new transformer has status {made['status']!r}"

    b2bi.update_transformer(transformerId=tid, status="active")
    detail = b2bi.get_transformer(transformerId=tid)
    assert detail["status"] == "active", f"GetTransformer status {detail['status']!r} after activation"
    assert detail["inputConversion"] == conversion, f"GetTransformer inputConversion {detail['inputConversion']!r}"
    assert detail["mapping"] == mapping, f"GetTransformer mapping {detail['mapping']!r}"
    assert "modifiedAt" in detail, f"an updated transformer reads no modifiedAt: {sorted(detail)!r}"

    # The listing may show the activation late; wait until it does.
    deadline = time.monotonic() + 60
    while True:
        item = _entry(b2bi, tid)
        if item is not None and item.get("status") == "active":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"ListTransformers never showed the active transformer: {item!r}")
        time.sleep(2)

    listed = {k: item.get(k) for k in _SHARED}
    read = {k: detail.get(k) for k in _SHARED}
    assert listed == read, f"ListTransformers entry {listed!r} differs from GetTransformer {read!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
