from __future__ import annotations

from collections.abc import Mapping

import pytest

from prism_human_plus import (
    HumanPlusError,
    Participant,
    RelayResponse,
    RelayStream,
    SsePostRelayTransport,
    SurfaceAttachment,
    SurfaceInvitation,
)

SECRET = "secret-token-016"
TOO_SHORT = (
    "Human+ relay token is too short: it needs 16 characters without the white space around it."
)
FRAME = {"jsonrpc": "2.0", "id": 7, "method": "tools/call"}


def invitation(token: str) -> SurfaceInvitation:
    return SurfaceInvitation(
        relay_base_url="https://8.8.8.8",
        session_id="demo_001",
        token=token,
        surface_id="sheet:budget",
        application="Budget",
    )


@pytest.mark.parametrize("token", [f"{SECRET}\n", f"{SECRET}\r\n", f" \t\r\n{SECRET}\n\r\t "])
def test_a_token_is_used_without_space_tab_cr_or_lf_around_it(token: str) -> None:
    assert invitation(token).token == SECRET


@pytest.mark.parametrize("character", ["\v", "\f", "\0", "\x1c", "\x85", "\xa0", "\u2003"])
def test_a_token_keeps_every_other_character_around_it(character: str) -> None:
    assert invitation(character + SECRET + character).token == character + SECRET + character


def test_a_token_keeps_white_space_inside_it() -> None:
    assert invitation("secret token\t016").token == "secret token\t016"


@pytest.mark.parametrize("token", ["", "a" * 15, "a" * 15 + "\n", " " * 20 + "a", " " * 16])
def test_a_token_that_needs_the_white_space_around_it_to_be_long_enough_is_refused(
    token: str,
) -> None:
    with pytest.raises(HumanPlusError) as refused:
        invitation(token)

    assert str(refused.value) == TOO_SHORT


def test_the_length_of_a_token_is_counted_in_bytes_of_utf_8() -> None:
    assert invitation("é" * 8).token == "é" * 8

    with pytest.raises(HumanPlusError):
        invitation("é" * 7)


class Http:
    def __init__(self) -> None:
        self.sent: list[tuple[str, str | None]] = []

    def post(self, url: str, headers: Mapping[str, str], body: str) -> RelayResponse:
        self.sent.append((url, headers.get("Authorization")))
        return RelayResponse(200)

    def stream(self, url: str, headers: Mapping[str, str]) -> RelayStream:
        return RelayStream(200, ['data: {"id":7}\n\n'])


def send(http: Http, token: str, auth_mode: str, action: str = "notify") -> None:
    attachment = SurfaceAttachment(
        "surface_x",
        "session:one",
        invitation(token),
        Participant("agent:one", "Agent", "#7c3aed"),
        "py_client",
    )
    transport = SsePostRelayTransport(
        http, ["8.8.8.8"], egress_proxy="http://proxy:3128", auth_mode=auth_mode
    )
    if action == "detach":
        transport.detach(attachment)
    elif action == "exchange":
        transport.exchange(attachment, FRAME)
    else:
        transport.notify(attachment, FRAME)


@pytest.mark.parametrize("action", ["exchange", "notify", "detach"])
@pytest.mark.parametrize("code", [*(code for code in range(0x20) if code != 0x09), 0x7F])
def test_a_control_character_in_a_bearer_token_is_refused_before_anything_is_sent(
    action: str, code: int
) -> None:
    http = Http()

    with pytest.raises(HumanPlusError) as refused:
        send(http, f"secret-{chr(code)}token-0123456789", "bearer", action)

    assert type(refused.value) is HumanPlusError
    assert str(refused.value) == (
        "The Human+ relay token holds a character that cannot stand in a header, such as a line "
        "break, so nothing was sent."
    )
    assert http.sent == []


def test_a_bearer_token_may_hold_a_tab() -> None:
    http = Http()
    send(http, "secret-\ttoken-0123456789", "bearer")

    assert http.sent[0][1] == "Bearer secret-\ttoken-0123456789"


def test_a_bearer_token_is_sent_without_the_line_break_it_was_read_with() -> None:
    http = Http()
    send(http, f"{SECRET}\n", "bearer")

    assert http.sent[0][1] == f"Bearer {SECRET}"


def test_a_control_character_of_a_token_in_the_query_string_is_escaped() -> None:
    http = Http()
    send(http, "secret-\ntoken-0123456789", "query")

    assert "token=secret-%0Atoken-0123456789&" in http.sent[0][0]


def test_the_repr_of_an_invitation_and_of_an_attachment_does_not_show_the_token() -> None:
    ticket = invitation(SECRET)
    attachment = SurfaceAttachment(
        "surface_x",
        "session:one",
        ticket,
        Participant("agent:one", "Agent", "#7c3aed"),
        "py_client",
    )

    for text in (repr(ticket), str(ticket), repr(attachment), str(attachment)):
        assert SECRET not in text
        assert "demo_001" in text
    assert ticket.token == SECRET
    assert ticket != invitation("another-token-016")
