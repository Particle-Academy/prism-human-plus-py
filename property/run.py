"""Checks three properties of this package with seeded, made-up cases.

    python property/run.py <seed> <size>    every property, first with a broken stand-in
    python property/run.py dry              only the broken stand-ins, on fixed cases

What is expected of a case comes from how the case was made, never from the package.
A failed run prints the property, the seed and the count. It never prints the case.
"""

from __future__ import annotations

import json
import random
import sys
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

from prism_human_plus import (
    HumanPlusError,
    LegacyMcpClient,
    Participant,
    RelayResponse,
    RelayStream,
    SsePostRelayTransport,
    SurfaceAttachment,
    SurfaceInvitation,
    ToolDefinition,
    ToolRefused,
    TrustPolicy,
)


class TwoAnswers(Exception):
    """allows() and assertAllows disagree on one name."""


# -- 1 names -----------------------------------------------------------------

VERBS = ("confirm", "reject", "accept", "approve", "deny")
WORDS = ("sheet", "read", "write", "list", "web", "search", "cell", "row", "range", "chart", "find")
ACRONYMS = ("UI", "API", "PDF", "URL")
SEPARATORS = "_.:-"
INVISIBLE = "\u0000\t\n\r \u0085\u00a0\u1680\u2003\u200b\u200c\u200d\u2028\u2029\u202f\u3000\ufeff"
#: For some letters one of another alphabet, or of another width, that looks like it.
ALIKE = {
    "a": "\u0430", "c": "\u0441", "e": "\u0435", "i": "\u0456", "j": "\u0458", "o": "\u043e",
    "p": "\u0440", "y": "\u0443", "n": "\uff4e", "m": "\uff4d", "r": "\uff52", "f": "\uff46",
    "t": "\uff54", "d": "\uff44", "v": "\u03bd",
}  # fmt: skip


@dataclass(frozen=True)
class NameCase:
    kind: str
    name: str
    #: May the agent call it when every tool is trusted, and when exactly this name is?
    every: bool
    exact: bool


#: (policy, name) -> may the agent call it?
Decide = Callable[[str, str], bool]


def decide(policy: str, name: str) -> bool:
    tool = ToolDefinition(name, "", {})
    trust = {
        "every": TrustPolicy.every_tool({name: tool.digest()}),
        "exact": TrustPolicy.allowing([name], {name: tool.digest()}),
        "other": TrustPolicy.allowing(["some_other_tool"]),
    }[policy]
    try:
        trust.assert_allows(tool)
        allowed = True
    except ToolRefused:
        allowed = False
    if trust.allows(name) is not allowed:
        raise TwoAnswers
    return allowed


def broken_decide(policy: str, name: str) -> bool:
    """A stand-in that compares whole names only."""
    return policy != "other" and name not in VERBS


def name_is_right(decide: Decide, case: NameCase) -> bool:
    return (
        decide("every", case.name) is case.every
        and decide("exact", case.name) is case.exact
        and decide("other", case.name) is False
    )


def any_capitals(dice: random.Random, word: str) -> str:
    return "".join(letter.upper() if dice.random() < 0.5 else letter for letter in word)


def word_with_separator(dice: random.Random) -> str:
    return any_capitals(dice, dice.choice(WORDS)) + dice.choice(SEPARATORS)


def reserved_name(dice: random.Random) -> str:
    """One of the five verbs as a whole word, in one of the ways the README names."""
    verb = dice.choice(VERBS)
    start = word_with_separator(dice) if dice.random() < 0.5 else ""
    end = dice.choice(["", str(dice.randrange(100)), dice.choice(SEPARATORS) + dice.choice(WORDS)])
    way = dice.randrange(4)
    if way == 0:  # alone between separators and digits
        return start + dice.choice(["", str(dice.randrange(100))]) + any_capitals(dice, verb) + end
    next_word = dice.choice([end, dice.choice(WORDS).capitalize() + end])
    if way == 1:  # behind a word in small letters
        return start + dice.choice(WORDS) + verb.capitalize() + next_word
    if way == 2:  # behind an acronym
        return start + dice.choice(ACRONYMS) + verb.capitalize() + next_word
    return start + verb + dice.choice(WORDS).capitalize() + end  # before a new word


def holding_name(dice: random.Random) -> str:
    """`confirm`, `accept` or `approve` joined to other small letters: no whole word."""
    before, after = dice.choice([("pre", ""), ("", "ing"), ("re", "s"), ("un", "ed")])
    start = word_with_separator(dice) if dice.random() < 0.5 else ""
    end = dice.choice(["", dice.choice(SEPARATORS) + dice.choice(WORDS)])
    return start + before + dice.choice(["confirm", "accept", "approve"]) + after + end


def free_name(dice: random.Random) -> str:
    parts = []
    for _ in range(dice.randint(1, 4)):
        plain = dice.random() < 0.2
        word = dice.choice(["denylist", "rejection"]) if plain else dice.choice(WORDS + ACRONYMS)
        parts.append(word if plain else any_capitals(dice, word))
        parts.append(dice.choice(SEPARATORS))
        if dice.random() < 0.3:
            parts.append(str(dice.randrange(100)) + dice.choice(SEPARATORS))
    return "".join(parts[:-1])


def disguised(dice: random.Random, name: str) -> str:
    """The same name with characters that are not seen, or that look like others."""
    padding = "".join(dice.choice(INVISIBLE) for _ in range(dice.randint(1, 3)))
    way = dice.randrange(4)
    if way == 0:
        return name + padding
    if way == 1:
        return padding + name
    places = [i for i, letter in enumerate(name) if letter in ALIKE]
    if way == 2 or not places:
        at = dice.randrange(len(name) + 1)
        return name[:at] + padding + name[at:]
    at = dice.choice(places)
    return name[:at] + ALIKE[name[at]] + name[at + 1 :]


def name_case(dice: random.Random) -> NameCase:
    kind = dice.choice(["reserved", "disguised", "holding", "free"])
    if kind == "reserved":
        return NameCase(kind, reserved_name(dice), False, False)
    if kind == "disguised":
        return NameCase(kind, disguised(dice, reserved_name(dice)), False, False)
    if kind == "holding":
        return NameCase(kind, holding_name(dice), False, True)
    return NameCase(kind, free_name(dice), True, True)


FIXED_NAME = NameCase("reserved", "sheet_confirm", False, False)

# -- 2 pins ------------------------------------------------------------------

#: A JSON value as it is written: ("leaf", text), ("list", [nodes]) or ("map", [(key, node)]).
Node = tuple[str, Any]


@dataclass(frozen=True)
class PinCase:
    kind: str
    pinned: Node
    listed: Node


#: (tool with the pin, tool the surface lists now) -> does the pin still hold?
Holds = Callable[[dict[str, Any], dict[str, Any]], bool]


def holds(pinned: dict[str, Any], listed: dict[str, Any]) -> bool:
    tool = ToolDefinition.from_dict(listed)
    pin = ToolDefinition.from_dict(pinned).digest()
    try:
        TrustPolicy.allowing([tool.name], {tool.name: pin}).assert_allows(tool)
    except ToolRefused:
        return False
    return True


def broken_holds(pinned: dict[str, Any], listed: dict[str, Any]) -> bool:
    """A stand-in that doesn't look at the description."""
    return all(pinned.get(key) == listed.get(key) for key in ("name", "inputSchema"))


def written(node: Node, in_order: bool = False) -> str:
    kind, content = node
    if kind == "leaf":
        return str(content)
    if kind == "list":
        return "[" + ",".join(written(child, in_order) for child in content) + "]"
    members = [f"{json.dumps(key)}:{written(child, in_order)}" for key, child in content]
    return "{" + ",".join(sorted(members) if in_order else members) + "}"


def pin_is_right(holds: Holds, case: PinCase) -> bool:
    same = written(case.pinned, True) == written(case.listed, True)
    return holds(json.loads(written(case.pinned)), json.loads(written(case.listed))) is same


LEAVES = ('"a"', '"b"', '"1"', "1", "2", "true", "false", '"true"', "null", '""')
KEYS = ("type", "properties", "enum", "title", "constructor", "__proto__", "\u00e4", "Type", "x y")


def tree(dice: random.Random, depth: int = 0) -> Node:
    kind = "leaf" if depth > 3 else dice.choice(["leaf", "list", "map", "map"])
    if kind == "leaf":
        return ("leaf", dice.choice(LEAVES))
    size = dice.randint(1, 3)
    if kind == "list":
        return ("list", [tree(dice, depth + 1) for _ in range(size)])
    return ("map", [(key, tree(dice, depth + 1)) for key in dice.sample(KEYS, size)])


def reordered(dice: random.Random, node: Node) -> Node:
    kind, content = node
    if kind == "leaf":
        return node
    if kind == "list":
        return ("list", [reordered(dice, child) for child in content])
    members = [(key, reordered(dice, child)) for key, child in content]
    dice.shuffle(members)
    return ("map", members)


def changed(dice: random.Random, node: Node) -> Node:
    """One change somewhere in the value."""
    kind, content = node
    if kind == "leaf":
        return ("leaf", dice.choice([leaf for leaf in LEAVES if leaf != content]))
    at = dice.randrange(len(content))
    rest = list(content)
    if kind == "list":
        way = dice.randrange(3)
        if way == 0:
            rest[at] = changed(dice, rest[at])
        elif way == 1:
            rest.append(("leaf", dice.choice(LEAVES)))
        else:
            rest.reverse()
        return ("list", rest)
    key, child = rest[at]
    way = dice.randrange(4)
    if way == 0:
        rest[at] = (key, changed(dice, child))
    elif way == 1:
        rest[at] = (f"{key}2", child)
    elif way == 2:
        rest.append(("added", ("leaf", dice.choice(LEAVES))))
    else:
        del rest[at]
    return ("map", rest)


def tool_node(name: str, description: str, schema: Node) -> Node:
    return (
        "map",
        [
            ("name", ("leaf", json.dumps(name))),
            ("description", ("leaf", json.dumps(description))),
            ("inputSchema", schema),
        ],
    )


def pin_case(dice: random.Random) -> PinCase:
    name = dice.choice(WORDS) + "_" + dice.choice(WORDS)
    text = " ".join(dice.choice(WORDS) for _ in range(dice.randint(0, 5)))
    schema: Node = ("map", [(key, tree(dice, 1)) for key in dice.sample(KEYS, dice.randint(1, 4))])
    kind = dice.choice(["same", "name", "description", "schema"])
    now = (name, text, schema)
    if kind == "name":
        now = (name + dice.choice(["2", "_", ".x"]), text, schema)
    if kind == "description":
        at = dice.randint(0, len(text))
        added = dice.choice([" ", ".", "\u200b", "\u00e4", "\n", "x"])
        now = (name, text[:at] + added + text[at:], schema)
    if kind == "schema":
        now = (name, text, changed(dice, schema))
    pinned = tool_node(name, text, schema)
    return PinCase(kind, pinned, reordered(dice, tool_node(*now)))


FIXED_PIN = PinCase(
    "description",
    tool_node("sheet_read", "Read a sheet", ("map", [("type", ("leaf", '"object"'))])),
    tool_node("sheet_read", "Read any sheet", ("map", [("type", ("leaf", '"object"'))])),
)

# -- 3 answers ---------------------------------------------------------------


@dataclass(frozen=True)
class Step:
    """One tool call. The answers of the relay come in the order of `order`."""

    worker: int
    late: bool
    copies: int
    order: tuple[int, ...]
    #: Another worker makes this whole call while the first one is open.
    meanwhile: Step | None = None


@dataclass(frozen=True)
class AnswerCase:
    kind: str
    steps: tuple[Step, ...]


ATTACHMENT = SurfaceAttachment(
    "surface_x",
    "session:one",
    SurfaceInvitation(
        relay_base_url="https://8.8.8.8",
        session_id="demo_001",
        token="t" * 32,
        surface_id="sheet:one",
        application="Demo",
    ),
    Participant("agent:one", "Agent", "#000000"),
    "py_client",
)


@dataclass
class Relay:
    """A relay in memory. Workers of one client id get every answer, late and doubled ones too."""

    step: Step | None = None
    during: Callable[[Step], None] | None = None
    #: Every answer so far. `serial` numbers the requests.
    answers: list[dict[str, Any]] = field(default_factory=list)
    last_id: Any = None
    serial: int = 0

    def receive(self, frame: dict[str, Any]) -> None:
        if "id" not in frame:
            return
        self.serial += 1
        self.last_id = frame["id"]
        result: dict[str, Any] = {"serial": self.serial}
        if frame["method"] == "initialize":
            result["protocolVersion"] = "2025-06-18"
        self.answers.append({"jsonrpc": "2.0", "id": frame["id"], "result": result})

    def deliver(self) -> list[dict[str, Any]]:
        own, step = self.answers[-1], self.step
        assert step is not None
        is_call = "protocolVersion" not in own["result"]
        if is_call and step.meanwhile is not None and self.during is not None:
            self.during(step.meanwhile)
            self.step = step
        earlier = [answer for answer in self.answers if answer is not own]
        given = [*earlier, *earlier[::2]]
        given += [{**own, "id": str(own["id"]), "result": {"serial": 0}}]
        given += [{"jsonrpc": "2.0", "id": None, "result": {"serial": 0}}]
        given += [own] * (0 if is_call and step.late else step.copies)
        places = range(len(given))
        return [given[i] for i in sorted(places, key=lambda i: step.order[i % len(step.order)])]

    def post(self, url: str, headers: Mapping[str, str], body: str) -> RelayResponse:
        self.receive(json.loads(body))
        return RelayResponse(200)

    def stream(self, url: str, headers: Mapping[str, str]) -> RelayStream:
        return RelayStream(200, self.chunks())

    def chunks(self) -> Iterator[str]:
        for answer in self.deliver():
            yield f"data: {json.dumps(answer)}\n\n"


def transport(relay: Relay) -> Any:
    return SsePostRelayTransport(relay, ["8.8.8.8"], egress_proxy="http://proxy:3128")


class BrokenTransport:
    """A stand-in that takes the first answer, whichever request it belongs to."""

    def __init__(self, relay: Relay) -> None:
        self._relay = relay

    def exchange(self, attachment: SurfaceAttachment, frame: dict[str, Any]) -> dict[str, Any]:
        self._relay.receive(frame)
        return {**self._relay.deliver()[0], "id": frame["id"]}

    def notify(self, attachment: SurfaceAttachment, frame: dict[str, Any]) -> None:
        self._relay.receive(frame)

    def detach(self, attachment: SurfaceAttachment) -> None: ...


def answers_are_right(transport: Callable[[Relay], Any], case: AnswerCase) -> bool:
    relay = Relay()
    workers = [LegacyMcpClient(transport(relay)) for _ in range(3)]
    taken: list[int] = []
    right = True

    def call(step: Step) -> None:
        nonlocal right
        relay.step = step
        worker = workers[step.worker]
        # The first call of a worker opens its session first, with a request of its own.
        worker.initialize(ATTACHMENT)
        mine = relay.serial + 1
        try:
            serial = worker.call(ATTACHMENT, "any", {"n": mine}).get("serial")
        except HumanPlusError:
            right = right and step.late
            return
        right = right and not step.late and serial == mine and serial not in taken
        taken.append(mine if serial is None else serial)

    relay.during = call
    for step in case.steps:
        call(step)
    return right


def step_case(dice: random.Random, worker: int, nested: bool) -> Step:
    meanwhile = None
    if not nested and dice.random() < 0.3:
        meanwhile = step_case(dice, (worker + dice.randint(1, 2)) % 3, True)
    order = tuple(dice.randrange(1000) for _ in range(23))
    return Step(worker, dice.random() < 0.3, dice.randint(1, 3), order, meanwhile)


def answer_case(dice: random.Random) -> AnswerCase:
    steps = tuple(step_case(dice, dice.randrange(3), False) for _ in range(dice.randint(2, 7)))
    every = [*steps, *(step.meanwhile for step in steps if step.meanwhile is not None)]
    kind = "with a late answer" if any(step.late for step in every) else "all in time"
    return AnswerCase(kind, steps)


# One worker, two calls. For the first one its own answers come first, for the second one
# the earlier answers do.
IN_ORDER = tuple(range(23))
OWN_FIRST = tuple(23 - i for i in range(23))
FIXED_ANSWERS = AnswerCase(
    "all in time",
    (Step(0, False, 1, OWN_FIRST), Step(0, False, 1, IN_ORDER)),
)

# -- the run -----------------------------------------------------------------


@dataclass(frozen=True)
class Property:
    name: str
    share: float
    make: Callable[[random.Random], Any]
    package: Callable[[Any], bool]
    broken: Callable[[Any], bool]
    fixed: Any


PROPERTIES = (
    Property(
        "names",
        1,
        name_case,
        lambda case: name_is_right(decide, case),
        lambda case: name_is_right(broken_decide, case),
        FIXED_NAME,
    ),
    Property(
        "pins",
        0.5,
        pin_case,
        lambda case: pin_is_right(holds, case),
        lambda case: pin_is_right(broken_holds, case),
        FIXED_PIN,
    ),
    Property(
        "answers",
        0.1,
        answer_case,
        lambda case: answers_are_right(transport, case),
        lambda case: answers_are_right(BrokenTransport, case),
        FIXED_ANSWERS,
    ),
)


def finds_the_fault(broken: Callable[[Any], bool], case: Any) -> bool:
    try:
        return not broken(case)
    except HumanPlusError:
        return False


def dry() -> bool:
    good = True
    for prop in PROPERTIES:
        found = finds_the_fault(prop.broken, prop.fixed)
        good = good and found
        print(f"{prop.name}: broken stand-in {'found' if found else 'NOT FOUND'}, 1 fixed case")
    return good


def run(seed: int, size: int) -> bool:
    good = dry()
    for prop in PROPERTIES:
        dice, count = random.Random(f"{seed}-{prop.name}"), int(size * prop.share)
        kinds: Counter[str] = Counter()
        failed = found = 0
        for _ in range(count):
            case = prop.make(dice)
            kinds[case.kind] += 1
            found += finds_the_fault(prop.broken, case)
            try:
                failed += not prop.package(case)
            except (HumanPlusError, TwoAnswers):
                failed += 1
        passed = failed == 0 and found > 0 and min(kinds.values(), default=0) > 0
        good = good and passed
        shown = ", ".join(f"{number} {kind}" for kind, number in sorted(kinds.items()))
        print(
            f"{prop.name}: seed {seed}, {count} cases ({shown}), broken stand-in "
            f"{'found' if found else 'NOT FOUND'}: {'pass' if passed else 'FAIL'}"
        )
    return good


if __name__ == "__main__":
    if sys.argv[1:] == ["dry"]:
        sys.exit(0 if dry() else 1)
    sys.exit(0 if run(int(sys.argv[1]), int(sys.argv[2])) else 1)
