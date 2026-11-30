"""analyze-expense-inline-bytes-over-size-limit-rejected."""
from __future__ import annotations

import struct
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "analyze-expense-inline-bytes-over-size-limit-rejected"
GROUP = "document-limits"
SERVICES = ["textract"]

# The inline Document.Bytes length AWS enforces, 10 MB; it differs from the 5 MB the
# Document.Bytes documentation states for a document passed as bytes.
BYTES_CEILING = 10_485_760


def _section(name: bytes, content: bytes) -> bytes:
    checksum = zlib.crc32(name + content) & 0xFFFFFFFF
    return struct.pack(">I", len(content)) + name + content + struct.pack(">I", checksum)


def _invoice_image(length: int) -> bytes:
    """A blank 240x160 PNG whose private ``vaLu`` chunk brings it to exactly ``length`` bytes."""
    cols, lines = 240, 160
    pixels = zlib.compress((b"\x00" + b"\xf8" * cols) * lines)
    header = _section(b"IHDR", struct.pack(">IIBBBBB", cols, lines, 8, 0, 0, 0, 0))
    data = _section(b"IDAT", pixels)
    end = _section(b"IEND", b"")
    spare = length - 8 - len(header) - len(data) - len(end) - 12
    blob = b"\x89PNG\r\n\x1a\n" + header + _section(b"vaLu", b"\x07" * spare) + data + end
    assert len(blob) == length, f"made {len(blob)} bytes instead of {length}"
    return blob


def _rejection(send) -> tuple[str, str]:
    """(code, message) of the refusal; a success raises, naming what came back."""
    try:
        reply = send()
    except ClientError as exc:
        e = exc.response["Error"]
        return e.get("Code", ""), e.get("Message", "")
    raise AssertionError(f"a refusal was expected, the call returned {reply!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """AnalyzeExpense analyzes inline document bytes of exactly 10 MB and refuses one byte more
    with InvalidParameterException.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/limits-document.html
    """
    textract = ctx.client("textract")
    # Both documents travel inline in the request, so nothing is created and nothing is cleaned up.

    within = textract.analyze_expense(Document={"Bytes": _invoice_image(BYTES_CEILING)})
    assert within["DocumentMetadata"] == {"Pages": 1}, f"metadata {within['DocumentMetadata']!r}"
    assert len(within["ExpenseDocuments"]) == 1, (
        f"expected one expense document, got {len(within['ExpenseDocuments'])}"
    )

    refused = _rejection(
        lambda: textract.analyze_expense(Document={"Bytes": _invoice_image(BYTES_CEILING + 1)})
    )
    wanted = ("InvalidParameterException", "Request has invalid parameters")
    assert refused == wanted, f"one byte over the ceiling answered {refused!r}, expected {wanted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
