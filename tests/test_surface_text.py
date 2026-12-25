"""Text and shapes from a surface that Python itself trips over."""

from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest

from prism_human_plus import (
    HumanPlusError,
    HumanPlusManager,
    InMemoryAttachmentStore,
    Participant,
    SurfaceAttachment,
    SurfaceInvitation,
    SurfaceRevision,
    ToolDefinition,
    ToolRefused,
    TrustPolicy,
)

HALF = json.loads('"SURFACE \\ud800 WORDS"')
WRONG_PIN = {"sheet_read": "sha256:" + "0" * 32}


class Relay:
    """A surface with one tool. ``meta`` comes with the answer of every call."""

    def __init__(self, tool: dict[str, Any], meta: dict[str, Any] | None = None) -> None:
        self.tool = {"name": "sheet_read", "inputSchema": {"type": "object"}, **tool}
        self.meta = meta or {}
        self.calls = 0

    def exchange(self, attachment: SurfaceAttachment, frame: dict[str, Any]) -> dict[str, Any]:
        result: dict[str, Any] = {"protocolVersion": "2025-06-18"}
        if frame["method"] == "tools/list":
            result = {"tools": [self.tool]}
        elif frame["method"] == "tools/call":
            self.calls += 1
            result = {"content": [{"type": "text", "text": "state"}], "_meta": self.meta}
        return {"jsonrpc": "2.0", "id": frame["id"], "result": result}

    def notify(self, attachment: SurfaceAttachment, frame: dict[str, Any]) -> None: ...

    def detach(self, attachment: SurfaceAttachment) -> None: ...


def join(relay: Relay, trust: TrustPolicy) -> tuple[HumanPlusManager, str]:
    manager = HumanPlusManager(relay, InMemoryAttachmentStore(), trust)
    invitation = SurfaceInvitation(
        relay_base_url="https://relay.example.com",
        session_id="demo_001",
        token="a" * 32,
        surface_id="sheet:budget",
        application="Budget",
    )
    attachment = manager.attach(
        "session:one", invitation, Participant("agent:one", "Agent", "#7c3aed")
    )
    return manager, attachment.id


@pytest.mark.parametrize(
    "tool",
    [
        pytest.param({"description": HALF}, id="the description"),
        pytest.param({"inputSchema": {"type": "object", "title": HALF}}, id="a schema value"),
        pytest.param({"inputSchema": {"type": "object", HALF: 1}}, id="a schema key"),
    ],
)
def test_a_pinned_tool_with_half_a_surrogate_pair_is_a_changed_tool(tool: dict[str, Any]) -> None:
    relay = Relay(tool)
    manager, id = join(relay, TrustPolicy.every_tool(pins=WRONG_PIN))

    for action in (
        lambda: manager.tools("session:one", id),
        lambda: manager.call("session:one", id, "sheet_read"),
    ):
        with pytest.raises(ToolRefused) as refused:
            action()
        assert str(refused.value) == "Human+ tool definition pin changed for [sheet_read]."
    assert relay.calls == 0


def test_a_tool_with_half_a_surrogate_pair_is_held_to_its_own_pin() -> None:
    tool = ToolDefinition("sheet_read", HALF, {"type": "object"})
    other = ToolDefinition("sheet_read", HALF.replace("\ud800", "\ud801"), {"type": "object"})
    policy = TrustPolicy.every_tool(pins={"sheet_read": tool.digest()})

    policy.assert_allows(tool)
    with pytest.raises(ToolRefused):
        policy.assert_allows(other)


def test_the_digest_of_well_formed_text_is_the_sha_256_of_its_utf_8() -> None:
    text = "Zo\u00eb \u8868 \U0001f642 \uffff"
    canonical = f'{{"description":"{text}","inputSchema":{{}},"name":"t"}}'
    expected = "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]

    assert ToolDefinition("t", text, {}).digest() == expected


def test_a_revision_marker_with_half_a_surrogate_pair_is_refused_without_its_text() -> None:
    manager, id = join(Relay({}, {"revision": HALF}), TrustPolicy.every_tool())

    for action in (
        lambda: manager.call("session:one", id, "sheet_read"),
        lambda: SurfaceRevision.observed(HALF, "sheet_read"),
    ):
        with pytest.raises(HumanPlusError) as refused:
            action()
        assert type(refused.value) is HumanPlusError
        assert str(refused.value) == "A surface revision marker is not valid Unicode."
        assert refused.value.__cause__ is None
        assert refused.value.__context__ is None


@pytest.mark.parametrize("depth", [1_000, 20_000])
@pytest.mark.parametrize("container", ["object", "list"])
def test_a_pinned_tool_whose_schema_is_nested_too_deeply_is_refused(
    depth: int, container: str
) -> None:
    schema: Any = "SURFACE WORDS"
    for _ in range(depth):
        schema = {"a": schema} if container == "object" else [schema]
    relay = Relay({"inputSchema": {"a": schema}})
    manager, id = join(relay, TrustPolicy.every_tool(pins=WRONG_PIN))

    for action in (
        lambda: manager.tools("session:one", id),
        lambda: manager.call("session:one", id, "sheet_read"),
    ):
        with pytest.raises(ToolRefused) as refused:
            action()
        assert str(refused.value) == (
            "Human+ tool definition is nested too deeply to compare with a pin."
        )
        assert refused.value.__cause__ is None
        assert refused.value.__context__ is None
    assert relay.calls == 0
