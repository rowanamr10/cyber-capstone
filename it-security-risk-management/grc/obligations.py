"""Step 3.3 - turns legal text into structured obligations: who must do what, by when, under which condition.

Rules only, no AI: the same text always gives the same answer. These fields are what step 3.4 compares, so a mapping
never rests on similar wording alone. The result is a proposal: a person can check it against the source text.
"""
import re

MODAL = re.compile(r"\b(shall not|must not|may not|shall|must|(?:is|are) required to)\b", re.I)
INTRO = re.compile(r"^(where|when|if|in the event|in case|in the case|before|after|upon|without prejudice|for the purposes?|"
                   r"in accordance|on the basis|taking into account|by way of|by \d)", re.I)
CONDITION = re.compile(r"\b(unless|except where|except when|except as|if|where|when|provided that|in the event of|"
                       r"in the case of|before|after)\b[^.;]*", re.I)
NUMBER = r"(?:\d+|one|two|three|four|five|six|seven|ten|twelve)"
UNIT = r"(?:working |calendar |business )?(?:hour|day|week|month|year)s?"
DEADLINES = [
    re.compile(rf"\b(?:within|not later than|no later than|at the latest)\s+(?:a period of )?{NUMBER} {UNIT}", re.I),
    re.compile(rf"\b(?:for )?(?:at least|a period of|a minimum of) (?:every )?{NUMBER} {UNIT}", re.I),
    re.compile(rf"\bfor {NUMBER} {UNIT}", re.I),
    re.compile(rf"\bevery {NUMBER} {UNIT}", re.I),
    re.compile(r"\bwithout (?:undue|unjustified) (?:further )?delay|\bimmediately\b(?! available)|\bonce a day\b|\bdaily\b", re.I),
]
# Words for a public body and for a private one. A duty of a public body is not a task for the company.
PUBLIC_BODY = re.compile(r"\b(member states?|commission|authorit(?:y|ies)|cent(?:er|re)|agency|minister|ministry|courts?|"
                         r"csirts?|board|council|parliament|enisa|cooperation group|cyclone|points? of contact)\b", re.I)
ORGANIZATION = re.compile(r"\b(entit(?:y|ies)|organi[sz]ations?|controllers?|processors?|operators?|providers?|"
                          r"compan(?:y|ies)|management|undertakings?|institutions?|licensees?|registries|representatives?|"
                          r"officers?|staff|employees?|users?|senders?|suppliers?|developers?|banks?|merchants?)\b", re.I)
NOT_A_DUTY = re.compile(r"^be (?:without prejudice|considered|deemed|understood)\b|^apply\b", re.I)
DELEGATES = re.compile(r"^(?:ensure|require|provide|oblige)s?,?(?: [^,.;]{0,80}?,)? that,? (.+)$", re.I | re.S)
REQUIRES = re.compile(r"^(?:require|oblige)s? (.+?) to (?=[a-z])(.+)$", re.I | re.S)
VERB = re.compile(r"\b(?:shall|must|(?:is|are) required to|take|takes|notify|notifies|have|has|use|uses|implement|"
                  r"implements|submit|submits|communicate|communicates|approve|approves|inform|informs|keep|keeps|collect|"
                  r"collects|provide|provides|follow|follows|report|reports|put|puts)\b", re.I)


def sentences(text):
    parts = re.split(r"(?<=[.;])\s+(?=[A-Z])", " ".join(text.split()))
    return [p for p in parts if p]


def find_deadlines(text):
    found = []
    for pattern in DEADLINES:
        for m in pattern.finditer(text):
            if not any(m.group(0).lower() in f for f in found):
                found.append(m.group(0).lower())
    return found


def who(actor):
    if PUBLIC_BODY.search(actor):
        return "public body"
    return "organization" if ORGANIZATION.search(actor) else "unclear"


def _split_intro(text):
    """"Where X happens, the controller" -> (["Where X happens"], "the controller")"""
    intros = []
    while INTRO.match(text) and "," in text:
        intro, _, text = text.partition(",")
        intros.append(intro.strip())
        text = re.sub(r"^point \(\w\),?\s*", "", text.strip())
    return intros, text


def parse_sentence(sentence):
    """One obligation, or None when the sentence does not oblige anybody."""
    sentence = re.sub(r",? inter alia,?", "", sentence)
    modal = MODAL.search(sentence)
    if not modal:
        return None
    subject, rest = sentence[:modal.start()].strip(" ,"), sentence[modal.end():]
    conditions, subject = _split_intro(subject)
    aside = re.match(r"\s*,([^,]+),\s*", rest)  # "shall, to the extent possible, follow"
    if aside:
        conditions.append(aside[1].strip())
        rest = rest[aside.end():]
    rest = re.sub(r"^(?:in particular |(?!only)\w+ly )", "", rest.strip(" :,"))
    if NOT_A_DUTY.match(rest):
        return None
    prohibited = "not" in modal.group(0).lower()

    delegated = DELEGATES.match(re.sub(r"^also ", "", rest))
    if delegated and PUBLIC_BODY.search(subject):  # "States shall ensure that entities take measures": entities act
        intros, inner_text = _split_intro(delegated.group(1).strip(" ,"))
        inner = VERB.search(inner_text)
        if inner and inner.start() > 0:
            conditions += intros
            subject, rest = inner_text[:inner.start()].strip(" ,"), inner_text[inner.start():]
            rest = MODAL.sub("", rest, count=1).strip() if MODAL.match(rest) else rest

    elif PUBLIC_BODY.search(subject) and (required := REQUIRES.match(re.sub(r"^also ", "", rest))):
        subject, rest = required.groups()  # "States shall require providers to keep a register"
    about = f"{subject} {' '.join(conditions)}" if subject.lower() in ("it", "they") else subject

    passive = re.match(r"(?:also |only |always )?be (?:\w+ly )?(\w+(?:ed|en|wn)|kept|made|done|run|sent|held|set|put)\b"
                       r"\s*(.*)$", rest, re.S)
    if passive:
        by = re.search(r"\bby (the [^,.;]+)", passive.group(2))
        actor = by[1] if by and PUBLIC_BODY.search(by[1]) else "not stated"
        action, target = passive.group(1), f"{subject} {passive.group(2)}".strip()
    else:
        verb = re.match(r"(?:(?:also|only|always) )?((?:be \w+)|(?:carry|set|put|draw) (?:out|up|in place)|\S+)\s*", rest)
        action, target = (verb[1].strip(",.;:"), rest[verb.end():]) if verb else ("", rest)
        actor = subject or "not stated"
    conditions += [m.group(0).strip() for m in CONDITION.finditer(rest)]
    return {
        "actor": actor,
        "applies_to": who(about if actor == subject else actor),
        "type": "prohibition" if prohibited else "right" if target.startswith("the right ") else "obligation",
        "action": action.lower(),
        "object": target.rstrip(" .;:"),
        "deadlines": find_deadlines(sentence),
        "conditions": conditions,
        "sentence": sentence,
    }


def parse_obligations(text):
    """All obligations in a clause. "They shall be adopted..." without an actor continues the sentence before it."""
    found = []
    for sentence in sentences(text):
        o = parse_sentence(sentence)
        if o:
            if o["applies_to"] == "unclear" and found:
                o["applies_to"] = found[-1]["applies_to"]
            found.append(o)
    return found


def parse_point(lead, point):
    """A list item: "...measures shall include the following:" + "incident handling". The lead gives who must act."""
    empty_lead = re.search(MODAL.pattern + r"\W*$", lead, re.I)  # "the operator shall:"
    if MODAL.search(point) or empty_lead or not lead.endswith(":"):
        return parse_obligations(f"{lead} {point}")
    found = [o for o in [parse_sentence(sentences(lead)[-1])] if o]
    for o in found[:1]:
        last = list(MODAL.finditer(lead))[-1:]
        verb = re.match(r"[\s:,]*(?:be )?(\w+)", lead[last[0].end():]) if last else None
        if len(MODAL.findall(lead)) > 1 and verb:  # "shall be based on X, and shall include the following:"
            o["action"] = verb[1].lower()
        o["object"] = point.rstrip(" .;")
        o["deadlines"] = find_deadlines(f"{lead} {point}")
        o["conditions"] += [m.group(0).strip() for m in CONDITION.finditer(point)]
        o["sentence"] = f"{lead} {point}"
    return found
