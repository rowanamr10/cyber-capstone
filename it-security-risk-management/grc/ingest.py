"""Step 3.3 - reads a regulation nobody prepared in advance (SRS M08-02).

PDF -> lines with page numbers -> articles, paragraphs and points -> requirements with structured obligations.
Every requirement keeps its article number and page, so a person can check it against the source.
"""
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone

import pymupdf

from grc.knowledge import UPLOADS
from grc.obligations import parse_obligations, parse_point

MAX_BYTES = 20 * 1024 * 1024
SHORT = {"article": "Art.", "section": "Sec.", "clause": "Clause", "rule": "Rule", "requirement": "Req."}
HEADING = re.compile(r"^(article|section|clause|rule|requirement)\s+(\d+[a-z]?(?:\.\d+)*)\s*(?:[:.\-–—]\s*(.*))?$", re.I)
PARAGRAPH = re.compile(r"^(?:(\d{1,2})\.|\((\d{1,2})\))(?:\s+(.*))?$")
POINT = re.compile(r"^\(([a-z])\)(?:\s+(.*))?$")
END = re.compile(r"^(annex|schedule|appendix)(\s+[ivxlc\d]+)?$", re.I)  # a line of its own, not "Annex I shall..."
SKIP = re.compile(r"^(chapter|title|part)\s+[ivxlc\d]+\b", re.I)


def read_pdf(data):
    """[(page number, line)] without the headers and footers that repeat (left and right pages can differ)."""
    if len(data) > MAX_BYTES:
        raise ValueError("the file is larger than 20 MB")
    if not data.startswith(b"%PDF"):
        raise ValueError("this is not a PDF file")
    try:
        with pymupdf.open(stream=data, filetype="pdf") as pdf:
            if pdf.needs_pass:
                raise ValueError("the PDF is protected with a password")
            pages = [[" ".join(line.split()) for line in page.get_text(sort=True).splitlines()] for page in pdf]
    except (pymupdf.FileDataError, pymupdf.EmptyFileError, RuntimeError) as error:
        raise ValueError(f"the PDF cannot be read: {error}") from error
    pages = [[line for line in page if line] for page in pages]
    if sum(len(line) for page in pages for line in page) < 100:
        raise ValueError("the PDF has no text: it is probably a scanned image")

    def shape(line):
        return re.sub(r"\d+", "#", line)  # "Page 3 of 9" and "Page 4 of 9" are the same footer

    # "Article 3" also looks the same on many pages, but it is content.
    edges = Counter(s for page in pages for s in {shape(line) for line in page[:3] + page[-3:]
                                                  if not (HEADING.match(line) or PARAGRAPH.match(line))})
    repeated = {s for s, n in edges.items() if len(pages) > 2 and n > len(pages) / 4 and n > 1}
    return [(number, line) for number, page in enumerate(pages, start=1) for line in page if shape(line) not in repeated]


def split_clauses(lines):
    """Articles -> paragraphs -> points. Text before the first article (preamble) and annexes are left out."""
    clauses, article, paragraph, current = [], None, None, None

    def add(ref, page, lead=None):
        used = sum(c["ref"] == ref or c["ref"].startswith(f"{ref} #") for c in clauses)
        ref = f"{ref} #{used + 1}" if used else ref  # every requirement needs its own reference
        clause = {"ref": ref, "page": page, "title": article["title"], "lead": lead, "lines": []}
        clauses.append(clause)
        return clause

    for page, line in lines:
        heading = HEADING.match(line)
        if heading:
            word, number, title = heading.groups()
            article = {"ref": f"{SHORT[word.lower()]} {number}", "title": title or "", "wants_title": not title,
                       "next_paragraph": 1}
            paragraph = current = None
            continue
        if article is None or SKIP.match(line):
            continue
        if END.match(line):
            break
        if article["wants_title"]:
            article["wants_title"] = False
            if not PARAGRAPH.match(line):
                article["title"] = line
                continue
        numbered = PARAGRAPH.match(line)
        if numbered and int(numbered[1] or numbered[2]) == article["next_paragraph"]:
            article["next_paragraph"] += 1
            current = paragraph = add(f"{article['ref']}({numbered[1] or numbered[2]})", page)
            paragraph["next_point"] = "a"
            line = numbered[3] or ""
        elif current is None:
            current = paragraph = add(article["ref"], page)
            paragraph["next_point"] = "a"
        point = POINT.match(line)
        if point and point[1] == paragraph["next_point"]:
            paragraph["next_point"] = chr(ord(point[1]) + 1)
            paragraph["has_points"] = True
            current = add(f"{paragraph['ref']}({point[1]})", page, lead=paragraph)
            line = point[2] or ""
        elif current is not paragraph and line[:1].isupper() and " ".join(current["lines"]).endswith("."):
            current = add(f"{paragraph['ref']} end", page)  # text after the last point belongs to the paragraph
        if line:
            current["lines"].append(line)
    return clauses


def _join(lines):
    text = " ".join(lines)
    return re.sub(r"(\w)- (?=[a-z])", r"\1-", text).strip()


def extract_requirements(lines):
    """(requirements, number of clauses read). A clause without "shall", "must"... is information, not a requirement."""
    requirements, clauses = [], split_clauses(lines)
    for clause in clauses:
        if clause.get("has_points"):
            continue  # the points carry its text
        text = point = _join(clause["lines"])
        if clause["lead"]:
            lead = _join(clause["lead"]["lines"])
            text, obligations = f"{lead} {point}", parse_point(lead, point)
        else:
            obligations = parse_obligations(text)
        if obligations:
            # "focus" is what this clause adds: ten points of one list share the same first sentence
            requirements.append({"ref": clause["ref"], "title": clause["title"] or clause["ref"], "text": text,
                                 "focus": point, "page": clause["page"], "obligations": obligations})
    _resolve_actors(requirements)
    return requirements, len(clauses)


def _resolve_actors(requirements):
    """"The measures referred to in paragraph 1 shall..." is a duty of whoever paragraph 1 is about."""
    first = {r["ref"]: r["obligations"][0]["applies_to"] for r in requirements}
    for r in requirements:
        paragraph = re.search(r"\bparagraph (\d+)", r["text"])
        source = first.get(f"{r['ref'].split('(')[0]}({paragraph[1]})") if paragraph else None
        for o in r["obligations"]:
            if o["applies_to"] == "unclear" and source:
                o["applies_to"] = source


def who_must_act(requirement):
    """One answer for the whole clause: a duty for an organization counts even if public bodies are named too."""
    found = {o["applies_to"] for o in requirement["obligations"]}
    return next(w for w in ("organization", "public body", "unclear") if w in found)


def ingest(data, framework_id, name, version="uploaded", file_name="upload.pdf"):
    """A framework record in the same shape as the files in data/frameworks/."""
    if not re.fullmatch(r"[A-Z][A-Z0-9]{1,19}", framework_id):
        raise ValueError("the id must be 2-20 capital letters or digits, for example NIS2")
    requirements, clause_count = extract_requirements(read_pdf(data))
    if not requirements:
        raise ValueError("no numbered articles with obligations were found in this PDF")
    return {
        "framework_id": framework_id, "name": name, "version": version, "kind": "uploaded",
        "source_url": file_name, "source_sha256": hashlib.sha256(data).hexdigest(),
        "uploaded_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "note": "Extracted automatically. A person must check it against the source.",
        "clause_count": clause_count, "requirements": requirements,
    }


def save_upload(framework, folder=UPLOADS):
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{framework['framework_id'].lower()}.json"
    path.write_text(json.dumps(framework, indent=1, ensure_ascii=False), encoding="utf-8")
    return path
