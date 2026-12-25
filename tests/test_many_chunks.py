"""What a stream may bring: how large one event may be, how much all of it, in what chunks."""

from __future__ import annotations

import json
import time
from collections.abc import Iterable, Iterator, Mapping
from typing import Any

import pytest

import prism_human_plus as human

ATTACHMENT = human.SurfaceAttachment(
    "surface_1",
    "session:one",
    human.SurfaceInvitation(
        relay_base_url="https://8.8.8.8",
        session_id="demo_001",
        token="a" * 32,
        surface_id="sheet:one",
        application="Demo",
    ),
    human.Participant("agent:one", "One", "#000000"),
    "py_client",
)


class Relay:
    def __init__(self, chunks: Iterable[str]) -> None:
        self._chunks = chunks

    def post(self, url: str, headers: Mapping[str, str], body: str) -> human.RelayResponse:
        return human.RelayResponse(200)

    def stream(self, url: str, headers: Mapping[str, str]) -> human.RelayStream:
        return human.RelayStream(200, iter(self._chunks))


def answer_in(chunks: Iterable[str], **options: Any) -> Any:
    transport = human.SsePostRelayTransport(
        Relay(chunks), ["8.8.8.8"], egress_proxy="http://proxy:1", **options
    )
    return transport.exchange(ATTACHMENT, {"jsonrpc": "2.0", "id": 7, "method": "tools/call"})[
        "result"
    ]


def event(message: dict[str, Any]) -> str:
    return f"data: {json.dumps(message)}\n\n"


def test_reads_one_long_event_in_one_byte_chunks_without_reading_it_again_for_each() -> None:
    text = "x" * 250_000
    before = time.process_time()

    assert answer_in(event({"id": 7, "result": {"text": text}})) == {"text": text}
    # Processor time. Reading everything again for each chunk took more than ten seconds.
    assert time.process_time() - before < 3


@pytest.mark.parametrize("size", [1, 2, 3, 5, 7, 1000])
def test_finds_the_answer_behind_other_events_in_chunks_of_any_size(size: int) -> None:
    everything = (
        ": hello\n\n"
        + event({"id": 6, "result": {}})
        + "\n\n"
        + event({"id": 7, "result": {"ok": True}})
        + event({"id": 7, "result": {"ok": False}})
    )
    chunks = [everything[at : at + size] for at in range(0, len(everything), size)]

    assert answer_in(["", *chunks]) == {"ok": True}


class Counted:
    """These chunks, and how many bytes of them were read."""

    def __init__(self, chunk: str, times: int | None = None) -> None:
        self._chunk = chunk
        self._times = times
        self.bytes = 0

    def __iter__(self) -> Iterator[str]:
        while self._times is None or self.bytes < self._times * len(self._chunk):
            self.bytes += len(self._chunk)
            yield self._chunk


def test_takes_the_answer_behind_500_kb_of_other_healthy_events() -> None:
    other = event({"id": 6, "result": {"text": "x" * 1000}})
    chunks = [other] * 500 + [event({"id": 7, "result": {"ok": True}})]

    assert answer_in(chunks) == {"ok": True}
    # The same in one chunk.
    assert answer_in(["".join(chunks)]) == {"ok": True}


def test_refuses_one_event_over_the_limit_while_it_is_read() -> None:
    chunks = Counted("x" * 1000, 5000)

    with pytest.raises(
        human.HumanPlusError, match="one event is larger than 262144 bytes.*max_frame_bytes"
    ):
        answer_in(chunks)
    assert chunks.bytes < 264_000


def test_ends_an_endless_stream_of_small_events_at_64_times_the_limit_of_one_event() -> None:
    chunks = Counted(": still here\n\n")

    with pytest.raises(
        human.HumanPlusError, match="more than 65536 bytes in one exchange.*max_frame_bytes"
    ):
        answer_in(chunks, max_frame_bytes=1024)
    assert 65_536 < chunks.bytes < 65_600


@pytest.mark.parametrize("size", [1, 7, 1000])
def test_counts_an_event_with_the_blank_line_that_ends_it(size: int) -> None:
    answer = 'data: {"id": 7, "result": {"ok": "\u00e9"}}\n\n'
    chunks = [answer[at : at + size] for at in range(0, len(answer), size)]
    total = len(answer.encode())

    assert answer_in(chunks, max_frame_bytes=total) == {"ok": "\u00e9"}
    with pytest.raises(human.HumanPlusError, match="one event is larger"):
        answer_in(chunks, max_frame_bytes=total - 1)
