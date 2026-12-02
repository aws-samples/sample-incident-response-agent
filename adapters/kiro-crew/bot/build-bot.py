#!/usr/bin/env python3
"""Build the importable Incident Response Agent bot file (incident-response-agent.kirobot).

A .kirobot is a small zip Kiro Crew imports under Bots -> Import from file. It
carries the bot's name, description, and rules. It cannot carry MCP servers, the
investigator ability, or the approval mode; those are set once in the dashboard
after import (see IMPORT.md).

Usage:  python3 build-bot.py            # writes incident-response-agent.kirobot next to this file
        python3 build-bot.py --check    # verify an existing file is well-formed
"""
import json
import os
import re
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "incident-response-agent.kirobot")
RULES_MAX = 4000  # Kiro Crew's member-rules cap.


def build():
    rules = open(os.path.join(HERE, "rules.md"), encoding="utf-8").read().strip()
    description = open(os.path.join(HERE, "description.txt"), encoding="utf-8").read().strip()
    if len(rules) > RULES_MAX:
        sys.exit(f"rules.md is {len(rules)} chars; Kiro Crew's limit is {RULES_MAX}")
    kirobot = {
        "format": "kirocrew.kirobot",
        "formatVersion": 1,
        "name": "Incident Response Agent",
        "description": description,
        "skills": [],
    }
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("kirobot.json", json.dumps(kirobot, indent=2) + "\n")
        # agent.json must be effectively empty: a .kirobot cannot bring MCP servers,
        # skills, or tool grants (Crew refuses those on import).
        z.writestr("agent.json", json.dumps({"mcpServers": {}, "skills": []}, indent=2) + "\n")
        z.writestr("rules.json", json.dumps({"rules": rules}, indent=2) + "\n")
    print(f"wrote {OUT} ({os.path.getsize(OUT)} bytes, rules {len(rules)} chars)")


def check():
    if not os.path.exists(OUT):
        sys.exit(f"{OUT} not found; run without --check to build it")
    with zipfile.ZipFile(OUT) as z:
        names = set(z.namelist())
        need = {"kirobot.json", "agent.json", "rules.json"}
        missing = need - names
        if missing:
            sys.exit(f"missing entries: {missing}")
        kb = json.loads(z.read("kirobot.json"))
        agent = json.loads(z.read("agent.json"))
        rules = json.loads(z.read("rules.json"))
    assert kb.get("format") == "kirocrew.kirobot", "bad format marker"
    assert kb.get("name") == "Incident Response Agent", "name must be Incident Response Agent"
    assert not agent.get("mcpServers"), "agent.json must carry no MCP servers"
    assert not agent.get("skills"), "agent.json must carry no skills"
    body = rules.get("rules", "")
    assert body == open(os.path.join(HERE, "rules.md"), encoding="utf-8").read().strip(), \
        "rules.json does not match rules.md"
    assert len(body) <= RULES_MAX, "rules exceed the limit"
    # No live identifiers may ride along in a public artifact. Check patterns rather
    # than embedding real account ids or codenames as literals in this source file.
    blob = (json.dumps(kb) + json.dumps(agent) + body).lower()
    assert not re.search(r"\b\d{12}\b", blob), "leaked token: 12-digit AWS account id"
    assert not re.search(r"sec\d{2,}", blob), "leaked token: conference session code"
    # Internal scenario / tooling codenames. Built from fragments so the codename
    # words themselves never appear as literals in this public source file.
    codenames = ["ph" + "antom", "is" + "engard"]
    for bad in codenames:
        assert bad not in blob, f"leaked token: {bad}"
    print(f"{OUT}: valid (name={kb['name']}, rules {len(body)} chars, no MCP/skills/leaks)")


if __name__ == "__main__":
    if "--check" in sys.argv:
        check()
    else:
        build()
        check()
