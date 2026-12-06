
"""
Generate a complete, presentation-ready digital forensic investigation report.

The deterministic forensic pipeline is the authoritative source of evidence.
Machine learning, RAG, and Ollama provide supplementary analysis.

Each investigation chain receives an independent AI interpretation.
Unreliable AI output is replaced with an evidence-grounded fallback.
"""

from __future__ import annotations

import dataclasses
import json
import numbers
import re
import socket
import urllib.error
import urllib.request

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

from forensic.report import report_to_markdown
from rag.retriever import ForensicRetriever


# ============================================================
# CONFIGURATION
# ============================================================

PROJECT_DIR = Path(__file__).resolve().parents[1]
OUTPUT_DIR = PROJECT_DIR / "outputs"

OLLAMA_URL = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "qwen2.5:1.5b"

OLLAMA_TIMEOUT = 600
OLLAMA_CONTEXT_SIZE = 4096
OLLAMA_MAX_OUTPUT = 384

MAX_RAG_DOCUMENTS = 12
MAX_RAG_TEXT_LENGTH = 2500

MAX_EVENTS_IN_PROMPT = 25
MAX_CONTEXT_CHARS = 6000

AI_VALIDATION_RETRIES = 1

REQUIRED_AI_SECTIONS = [
    "Chain-specific interpretation",
    "Important uncertainties",
    "Suggested evidence validation",
]

CANONICAL_HEADINGS = {
    heading.lower(): heading
    for heading in REQUIRED_AI_SECTIONS
}

BULLET_PREFIXES = ("-", "*", "•")

ML_FILES = [
    "ml_evaluation_results.csv",
    "ml_model_comparison.csv",
    "ml_all_models_comparison.csv",
    "ml_stability_summary.csv",
    "ml_stability_event_details.csv",
    "ml_stability_model_comparison.csv",
    "ml_ground_truth_evaluation.csv",
    "ml_feature_ablation.csv",
    "ml_advanced_stability_summary.csv",
    "final_ml_report.md",
]


# ============================================================
# GENERAL HELPERS
# ============================================================

def safe_value(value: Any) -> Any:
    """Convert Python and pandas values into JSON-safe values."""

    if value is None:
        return None

    if isinstance(value, dict):
        return {
            str(key): safe_value(item)
            for key, item in value.items()
        }

    if isinstance(value, (list, tuple, set)):
        return [safe_value(item) for item in value]

    if isinstance(value, (str, int, bool)):
        return value

    if isinstance(value, float):
        return None if value != value else value

    if hasattr(value, "tolist"):
        try:
            return safe_value(value.tolist())
        except Exception:
            pass

    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):
        pass

    if hasattr(value, "isoformat"):
        try:
            return value.isoformat()
        except Exception:
            pass

    if hasattr(value, "item"):
        try:
            return safe_value(value.item())
        except Exception:
            pass

    return str(value)


def dataframe_records(
    dataframe: pd.DataFrame,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    """Convert a DataFrame into JSON-safe records."""

    if dataframe is None or dataframe.empty:
        return []

    selected = dataframe.copy()

    if limit is not None:
        selected = selected.head(limit)

    return [
        {
            str(key): safe_value(value)
            for key, value in record.items()
        }
        for record in selected.to_dict(orient="records")
    ]


def pretty_json(data: Any) -> str:
    return json.dumps(
        data,
        indent=2,
        ensure_ascii=False,
        default=str,
    )


def compact_text(value: Any, limit: int = 350) -> str:
    if value is None:
        return ""

    text = re.sub(r"\s+", " ", str(value)).strip()

    if len(text) > limit:
        return text[:limit].rstrip() + "..."

    return text


def object_to_dict(obj: Any) -> dict[str, Any]:
    if isinstance(obj, dict):
        return dict(obj)

    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        try:
            return dataclasses.asdict(obj)
        except Exception:
            pass

    if hasattr(obj, "__dict__"):
        return dict(vars(obj))

    return {"description": str(obj)}


def normalize_heading(raw_heading: str) -> str:
    cleaned = re.sub(r"[*_:#`]+", "", raw_heading)
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned.strip().lower()


# ============================================================
# FORENSIC CHAIN INFORMATION
# ============================================================

EVENT_TYPE_KEYS = (
    "event_type",
    "type",
    "event",
    "action",
    "name",
    "category",
)


def normalize_event_reference(value: Any) -> str:
    """Normalize numeric and string event references."""

    if isinstance(value, numbers.Integral):
        return str(int(value))

    if isinstance(value, numbers.Real):
        numeric_value = float(value)

        if numeric_value.is_integer():
            return str(int(numeric_value))

    return str(value).strip()


def build_event_lookup(events: Any) -> dict[str, dict[str, Any]]:
    """Build a lookup from original pipeline event IDs."""

    if isinstance(events, pd.DataFrame):
        records = dataframe_records(events)

    elif isinstance(events, dict):
        records = list(events.values())

    elif isinstance(events, (list, tuple, set)):
        records = list(events)

    else:
        records = []

    lookup = {}

    for event in records:

        event_data = (
            event if isinstance(event, dict)
            else object_to_dict(event)
        )

        event_id = event_data.get("event_id")

        if event_id is None:
            continue

        lookup[normalize_event_reference(event_id)] = {
            str(key): safe_value(value)
            for key, value in event_data.items()
        }

    return lookup


def normalize_chain_events(
    chain_data: dict[str, Any],
    event_lookup: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Resolve chain event references into original event records."""

    event_key = next(
        (
            key
            for key in ("events", "chain_events", "event_records")
            if key in chain_data
        ),
        None,
    )

    if event_key is None:
        return chain_data

    events = chain_data.get(event_key)

    if isinstance(events, pd.DataFrame):
        items = dataframe_records(events)

    elif isinstance(events, dict):
        items = list(events.values())

    elif isinstance(events, (list, tuple, set)):
        items = list(events)

    elif events is None:
        items = []

    else:
        items = [events]

    normalized = []

    for event in items:

        if isinstance(event, dict):

            event_data = event

            if (
                event_lookup
                and event_data.get("event_id") is None
                and len(event_data) == 1
            ):
                reference = next(iter(event_data.values()))
                resolved = event_lookup.get(
                    normalize_event_reference(reference)
                )

                if resolved is not None:
                    normalized.append(dict(resolved))
                    continue

        elif isinstance(event, (str, numbers.Real)):

            reference = normalize_event_reference(event)
            resolved = (
                event_lookup.get(reference)
                if event_lookup
                else None
            )

            if resolved is not None:
                normalized.append(dict(resolved))
            else:
                normalized.append({
                    "event_reference": safe_value(event)
                })

            continue

        else:
            event_data = object_to_dict(event)

        normalized.append({
            str(key): safe_value(value)
            for key, value in event_data.items()
        })

    chain_data["events"] = normalized

    return chain_data


def collect_chain_information(res: Any) -> list[dict[str, Any]]:
    """Collect chains and resolve references to original pipeline events."""

    chains = getattr(res, "chains", [])

    event_lookup = build_event_lookup(
        getattr(res, "events", [])
    )

    result = []

    if isinstance(chains, pd.DataFrame):

        for index, record in enumerate(
            dataframe_records(chains),
            start=1,
        ):

            record.setdefault("chain_id", f"C{index:02d}")

            result.append(
                normalize_chain_events(record, event_lookup)
            )

        return result

    if isinstance(chains, dict):
        chain_items = [
            (str(key), value)
            for key, value in chains.items()
        ]
    else:
        chain_items = [
            (None, value)
            for value in (chains or [])
        ]

    for index, (key, chain) in enumerate(
        chain_items,
        start=1,
    ):

        chain_data = object_to_dict(chain)

        chain_data.setdefault(
            "chain_id",
            key if key else f"C{index:02d}",
        )

        chain_data = normalize_chain_events(
            chain_data,
            event_lookup,
        )

        result.append({
            str(name): safe_value(value)
            for name, value in chain_data.items()
        })

    return result


def gather_event_types(chain_data: dict[str, Any]) -> list[str]:
    """Return unique event types in their original order."""

    ordered = []

    def add(value: Any) -> None:
        if isinstance(value, str):
            value = value.strip()

            if value and value not in ordered:
                ordered.append(value)

    events = chain_data.get("events", [])

    if isinstance(events, (list, tuple)):

        for event in events:

            if isinstance(event, dict):

                for key in EVENT_TYPE_KEYS:
                    value = event.get(key)

                    if isinstance(value, str) and value.strip():
                        add(value)
                        break

            elif isinstance(event, str):
                add(event)

    event_types = chain_data.get("event_types", [])

    if isinstance(event_types, (list, tuple, set)):

        for value in event_types:
            add(value)

    return ordered


def build_chain_ai_summary(
    chain_data: dict[str, Any],
) -> dict[str, Any]:
    """Build a compact summary for an individual chain."""

    preferred_fields = [
        "chain_id",
        "aci_score",
        "risk_level",
        "severity",
        "entity_id",
        "user",
        "event_count",
        "matched_stages",
        "missing_stages",
        "coverage",
        "start_time",
        "end_time",
        "events",
        "event_types",
    ]

    summary = {
        field: safe_value(chain_data[field])
        for field in preferred_fields
        if field in chain_data
    }

    events = summary.get("events")

    if isinstance(events, list) and len(events) > MAX_EVENTS_IN_PROMPT:
        summary["events"] = events[:MAX_EVENTS_IN_PROMPT]
        summary["events_omitted"] = (
            len(events) - MAX_EVENTS_IN_PROMPT
        )

    return summary or safe_value(chain_data)


def build_chain_ai_context(
    chain_data: dict[str, Any],
) -> str:
    """Build compact evidence context for Ollama."""

    lines = []

    risk = (
        chain_data.get("risk_level")
        or chain_data.get("severity")
    )

    if risk:
        lines.append(f"Risk classification: {risk}")

    event_types = gather_event_types(chain_data)

    if event_types:
        lines.append(
            "Recorded activity types: "
            + ", ".join(event_types)
        )

    for key, label in (
        ("matched_stages", "Matched stages"),
        ("missing_stages", "Evidence gaps"),
    ):

        value = chain_data.get(key)

        if value:
            if isinstance(value, (list, tuple, set)):
                value = ", ".join(str(item) for item in value)

            lines.append(f"{label}: {value}")

    events = chain_data.get("events", [])

    if isinstance(events, list):

        for event in events[:MAX_EVENTS_IN_PROMPT]:

            if not isinstance(event, dict):
                continue

            event_type = event.get("event_type", "Unknown")
            summary = compact_text(event.get("summary", ""), 180)
            stage = event.get("stage", "")

            detail = f"- {event_type}"

            if stage:
                detail += f" | Stage: {stage}"

            if summary:
                detail += f" | Description: {summary}"

            lines.append(detail)

    context = "\n".join(lines)

    if not context:
        context = pretty_json(build_chain_ai_summary(chain_data))

    if len(context) > MAX_CONTEXT_CHARS:
        context = context[:MAX_CONTEXT_CHARS].rstrip()

    return context


# ============================================================
# ENTITY INFORMATION
# ============================================================

def collect_entity_information(res: Any) -> list[dict[str, Any]]:
    entities = getattr(res, "entities", [])

    if isinstance(entities, pd.DataFrame):
        return dataframe_records(entities)

    if isinstance(entities, dict):
        entities = list(entities.values())

    return [
        {
            str(key): safe_value(value)
            for key, value in object_to_dict(entity).items()
        }
        for entity in (entities or [])
    ]


# ============================================================
# MACHINE LEARNING INFORMATION
# ============================================================

def collect_ml_information(
    output_dir: Path = OUTPUT_DIR,
) -> dict[str, Any]:
    """Collect available ML evaluation results."""

    information = {}

    for filename in ML_FILES:

        file_path = output_dir / filename

        if not file_path.exists():
            continue

        try:

            if file_path.suffix.lower() == ".csv":

                dataframe = pd.read_csv(file_path)

                information[filename] = {
                    "type": "csv",
                    "rows": len(dataframe),
                    "columns": list(dataframe.columns),
                    "records": dataframe_records(
                        dataframe,
                        limit=30,
                    ),
                }

            elif file_path.suffix.lower() == ".md":

                content = file_path.read_text(
                    encoding="utf-8",
                    errors="replace",
                ).strip()

                information[filename] = {
                    "type": "markdown",
                    "content": content[:5000],
                }

        except Exception as exc:

            information[filename] = {
                "error": str(exc),
            }

    return information


# ============================================================
# RAG EVIDENCE
# ============================================================

def collect_rag_evidence(
    res: Any,
    max_documents: int = MAX_RAG_DOCUMENTS,
) -> dict[str, Any]:
    """Retrieve supporting documents using the forensic retriever."""

    try:

        retriever = ForensicRetriever()

        query = (
            "digital forensic investigation evidence "
            "attack chain suspicious events credential access "
            "archive creation database access external upload "
            "network activity authentication"
        )

        documents = retriever.retrieve(
            query,
            top_k=max_documents,
        )

        evidence = []

        for index, document in enumerate(
            documents or [],
            start=1,
        ):

            if isinstance(document, dict):

                content = (
                    document.get("content")
                    or document.get("page_content")
                    or document.get("text")
                    or ""
                )

                metadata = document.get("metadata", {})

            else:

                content = getattr(
                    document,
                    "page_content",
                    str(document),
                )

                metadata = getattr(
                    document,
                    "metadata",
                    {},
                )

            evidence.append({
                "document_number": index,
                "content": compact_text(
                    content,
                    MAX_RAG_TEXT_LENGTH,
                ),
                "metadata": safe_value(metadata),
            })

        return {
            "document_count": len(evidence),
            "documents": evidence,
        }

    except Exception as exc:

        return {
            "document_count": 0,
            "documents": [],
            "error": str(exc),
        }


# ============================================================
# AI PROMPT
# ============================================================

def build_report_prompt(
    context: str,
    chain_id: str = "Unknown",
    other_chain_ids: list[str] | None = None,
    retry: bool = False,
    validation_error: str = "",
) -> str:
    """Build an evidence-restricted prompt for one chain."""

    retry_instruction = ""

    if retry:
        retry_instruction = """
Correct your previous formatting errors.
Return only the three required sections.
Do not add any unsupported facts.
"""

    return f"""
You are a digital forensic report assistant.

Analyze ONLY the recorded evidence for this investigation chain.

The evidence supplied below is authoritative.
Do not invent events, users, timestamps, IP addresses,
attack techniques, or conclusions.

IMPORTANT FORENSIC RULES:
- An anomaly is not proof of an attack.
- Suspicious activity does not prove malicious intent.
- A blocked connection does not prove successful communication.
- An external upload does not prove data theft.
- Credential-related activity does not automatically prove
  successful credential extraction.
- Do not claim an event occurred unless it is listed below.
- Do not discuss other investigation chains.

Write exactly these three sections:

## Chain-specific interpretation
Write exactly two short prose sentences.
Explain the recorded activity cautiously.

## Important uncertainties
Write exactly two short bullet points.
Explain what the evidence cannot establish.

## Suggested evidence validation
Write exactly two short bullet points.
Suggest practical forensic checks.

Use clear, professional language.
Do not use numbered lists.
Do not include chain identifiers or numerical values.
Mention the actual recorded activity types.
Keep the response concise.

{retry_instruction}

INVESTIGATION CHAIN: {chain_id}

RECORDED EVIDENCE:
{context}
""".strip()


# ============================================================
# AI OUTPUT CLEANING AND VALIDATION
# ============================================================

def clean_ai_output(text: str) -> str:
    if not text:
        return ""

    text = text.strip()
    text = text.replace("\r\n", "\n").replace("\r", "\n")

    text = re.sub(
        r"```(?:markdown|md|text)?",
        "",
        text,
        flags=re.IGNORECASE,
    )

    text = text.replace("```", "")

    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)

    return text.strip()


def extract_ai_sections(text: str) -> dict[str, str]:
    sections = {}

    matches = list(
        re.finditer(
            r"^##[ \t]+(.+?)[ \t]*$",
            text,
            flags=re.MULTILINE,
        )
    )

    for index, match in enumerate(matches):

        heading = CANONICAL_HEADINGS.get(
            normalize_heading(match.group(1))
        )

        if heading is None:
            continue

        start = match.end()
        end = (
            matches[index + 1].start()
            if index + 1 < len(matches)
            else len(text)
        )

        sections[heading] = text[start:end].strip()

    return sections


def normalize_ai_output(text: str) -> str:
    cleaned = clean_ai_output(text)
    sections = extract_ai_sections(cleaned)

    if not sections:
        return cleaned

    output = []

    for heading in REQUIRED_AI_SECTIONS:

        content = sections.get(heading, "").strip()

        if heading == "Chain-specific interpretation":
            output.append(f"## {heading}\n{content}")
            continue

        bullets = []

        for line in content.splitlines():

            line = line.strip()

            if not line:
                continue

            line = re.sub(
                r"^(?:[-*•]|\d+[.)])\s*",
                "",
                line,
            ).strip()

            if line:
                bullets.append(f"- {line}")

        output.append(
            f"## {heading}\n" + "\n".join(bullets)
        )

    return "\n\n".join(output).strip()


def build_evidence_terms(
    chain_data: dict[str, Any],
) -> list[str]:
    terms = set()

    for event_type in gather_event_types(chain_data):

        for word in re.split(
            r"[^a-zA-Z]+",
            event_type.lower(),
        ):

            if len(word) >= 4:
                terms.add(word)

    return sorted(terms)


def validate_chain_specific_claims(
    text: str,
    allowed_event_types: list[str],
) -> list[str]:
    """Reject specific activity claims absent from the chain."""

    allowed = {
        item.lower()
        for item in allowed_event_types
    }

    rules = [
        (
            ("lsass", "credential dump", "credential dumping",
             "credential extraction", "credentials were extracted"),
            {"credential_dump"},
            "Unsupported credential-access claim.",
        ),
        (
            ("external upload", "uploaded data", "data exfiltration",
             "exfiltrated", "external transfer"),
            {"external_upload"},
            "Unsupported external-transfer claim.",
        ),
        (
            ("archive creation", "archive created", "created an archive"),
            {"archive_created"},
            "Unsupported archive-creation claim.",
        ),
        (
            ("database access", "database query", "accessed the database"),
            {"db_access"},
            "Unsupported database-access claim.",
        ),
        (
            ("powershell", "power shell"),
            {"powershell_exec"},
            "Unsupported PowerShell claim.",
        ),
        (
            ("vpn login", "vpn session", "vpn authentication"),
            {"vpn_login"},
            "Unsupported VPN claim.",
        ),
        (
            ("failed login", "failed logon", "unsuccessful authentication",
             "authentication failure", "login failures"),
            {"login_failed", "vpn_auth_failed"},
            "Unsupported failed-authentication claim.",
        ),
        (
            ("blocked connection", "firewall blocked",
             "connection was blocked"),
            {"connection_blocked"},
            "Unsupported blocked-connection claim.",
        ),
        (
            ("process creation", "process started", "process execution"),
            {"process_create"},
            "Unsupported process-creation claim.",
        ),
        (
            ("successful login", "logged in", "logged on",
             "successful authentication"),
            {"login", "login_success", "vpn_login"},
            "Unsupported successful-login claim.",
        ),
    ]

    lowered = text.lower()
    errors = []

    for phrases, required_types, message in rules:

        if any(phrase in lowered for phrase in phrases):

            if not required_types.intersection(allowed):
                errors.append(message)

    return errors


def validate_ai_interpretation(
    text: str,
    chain_id: str,
    other_chain_ids: list[str] | None = None,
    evidence_terms: list[str] | None = None,
    allowed_event_types: list[str] | None = None,
) -> tuple[bool, str, list[str]]:
    """Check AI structure and whether its claims fit the chain."""

    other_chain_ids = other_chain_ids or []
    evidence_terms = evidence_terms or []
    allowed_event_types = allowed_event_types or []

    original = clean_ai_output(text)

    if not original:
        return False, "Empty response.", []

    raw_headings = re.findall(
        r"^##[ \t]+(.+?)[ \t]*$",
        original,
        flags=re.MULTILINE,
    )

    headings = [
        CANONICAL_HEADINGS.get(normalize_heading(item))
        for item in raw_headings
    ]

    if headings != REQUIRED_AI_SECTIONS:
        return False, "Incorrect report sections or section order.", []

    cleaned = normalize_ai_output(original)
    sections = extract_ai_sections(cleaned)

    if len(sections) != 3:
        return False, "Missing report sections.", []

    if re.search(r"\b\d+(?:\.\d+)?\b", cleaned):
        return False, "Numerical values are not permitted.", []

    for other_id in other_chain_ids:

        if other_id and re.search(
            rf"\b{re.escape(other_id)}\b",
            cleaned,
            flags=re.IGNORECASE,
        ):
            return False, "Response references another chain.", []

    interpretation = sections["Chain-specific interpretation"]

    if any(
        line.strip().startswith(BULLET_PREFIXES)
        for line in interpretation.splitlines()
        if line.strip()
    ):
        return False, "Interpretation must use prose.", []

    sentences = [
        item.strip()
        for item in re.split(
            r"(?<=[.!?])\s+",
            interpretation.strip(),
        )
        if item.strip()
    ]

    if len(sentences) != 2:
        return False, "Interpretation must contain two sentences.", []

    for heading in REQUIRED_AI_SECTIONS[1:]:

        lines = [
            line.strip()
            for line in sections[heading].splitlines()
            if line.strip()
        ]

        if len(lines) != 2:
            return False, f"{heading} must contain two bullet points.", []

        if any(
            not line.startswith(BULLET_PREFIXES)
            for line in lines
        ):
            return False, f"{heading} must contain bullet points only.", []

    if evidence_terms:

        lowered = cleaned.lower()

        if not any(term in lowered for term in evidence_terms):
            return False, "No recorded activity type was mentioned.", []

    claim_errors = validate_chain_specific_claims(
        cleaned,
        allowed_event_types,
    )

    if claim_errors:
        return False, "; ".join(claim_errors), []

    return True, "Validated.", [cleaned]


# ============================================================
# EVIDENCE-GROUNDED FALLBACK
# ============================================================

FALLBACK_RULES = [
    {
        "tokens": {"credential_dump"},
        "label": "credential-related process access",
        "interpretation": (
            "The recorded activity includes access to a "
            "credential-related process."
        ),
        "uncertainty": (
            "The available evidence does not establish that "
            "credentials were successfully extracted."
        ),
        "validation": (
            "Review process-access telemetry, memory-related "
            "artifacts, and endpoint security records."
        ),
    },
    {
        "tokens": {"external_upload"},
        "label": "an external data transfer",
        "interpretation": (
            "The recorded activity includes an external data "
            "transfer that requires investigation."
        ),
        "uncertainty": (
            "The transfer alone does not establish that sensitive "
            "data was disclosed or stolen."
        ),
        "validation": (
            "Verify the destination, transfer purpose, and "
            "available network records."
        ),
    },
    {
        "tokens": {"db_access"},
        "label": "database access",
        "interpretation": (
            "Database access is present in the recorded "
            "investigation activity."
        ),
        "uncertainty": (
            "The available records may not identify which data "
            "was accessed or whether it was misused."
        ),
        "validation": (
            "Review database audit logs, queries, accessed "
            "records, and account permissions."
        ),
    },
    {
        "tokens": {"archive_created"},
        "label": "archive creation",
        "interpretation": (
            "Archive creation is recorded and may be relevant "
            "to the surrounding activity."
        ),
        "uncertainty": (
            "Archive creation alone does not establish "
            "unauthorized collection."
        ),
        "validation": (
            "Inspect archive metadata, contents, hashes, and "
            "the process that created it."
        ),
    },
    {
        "tokens": {"powershell_exec"},
        "label": "PowerShell execution",
        "interpretation": (
            "PowerShell execution warrants review in the context "
            "of the surrounding activity."
        ),
        "uncertainty": (
            "The available command and execution context may not "
            "establish malicious intent."
        ),
        "validation": (
            "Examine command-line arguments, script content, "
            "and process ancestry."
        ),
    },
    {
        "tokens": {"connection_blocked"},
        "label": "a blocked network connection",
        "interpretation": (
            "The records include a blocked network connection."
        ),
        "uncertainty": (
            "A blocked connection does not establish successful "
            "communication or data transfer."
        ),
        "validation": (
            "Correlate firewall records with endpoint and "
            "network telemetry."
        ),
    },
    {
        "tokens": {"login_failed", "vpn_auth_failed"},
        "label": "an unsuccessful authentication attempt",
        "interpretation": (
            "The records include an unsuccessful authentication "
            "attempt."
        ),
        "uncertainty": (
            "A failed login alone does not establish brute-force "
            "activity or unauthorized access."
        ),
        "validation": (
            "Correlate authentication records with account, "
            "host, and session activity."
        ),
    },
    {
        "tokens": {"login", "login_success"},
        "label": "authentication activity",
        "interpretation": (
            "Authentication activity should be correlated with "
            "the surrounding endpoint events."
        ),
        "uncertainty": (
            "The available login record may not independently "
            "establish who controlled the session."
        ),
        "validation": (
            "Verify account ownership, session details, and "
            "endpoint authentication logs."
        ),
    },
    {
        "tokens": {"process_create"},
        "label": "process creation",
        "interpretation": (
            "Process creation is recorded in the investigation "
            "chain and should be reviewed in context."
        ),
        "uncertainty": (
            "Process creation alone does not establish malicious "
            "execution or intent."
        ),
        "validation": (
            "Review process details, executable metadata, "
            "command-line arguments, and parent processes."
        ),
    },
]

GENERIC_UNCERTAINTIES = [
    "The available records do not independently establish malicious intent.",
    "Additional independent evidence is required before drawing conclusions.",
]

GENERIC_VALIDATIONS = [
    "Correlate the recorded events with original system and security logs.",
    "Preserve relevant artifacts and document their integrity.",
]


def extract_event_tokens(
    chain_data: dict[str, Any],
) -> set[str]:
    tokens = set()

    events = chain_data.get("events", [])

    if isinstance(events, (list, tuple)):

        for event in events:

            if isinstance(event, dict):

                for key in EVENT_TYPE_KEYS:

                    value = event.get(key)

                    if isinstance(value, str):
                        tokens.update(
                            re.findall(r"[a-z0-9_]+", value.lower())
                        )

            elif isinstance(event, str):
                tokens.update(
                    re.findall(r"[a-z0-9_]+", event.lower())
                )

    for event_type in chain_data.get("event_types", []) or []:

        if isinstance(event_type, str):
            tokens.update(
                re.findall(r"[a-z0-9_]+", event_type.lower())
            )

    return tokens


def build_evidence_grounded_fallback(
    chain_data: dict[str, Any],
) -> str:
    """Generate a readable fallback using only recorded activity."""

    tokens = extract_event_tokens(chain_data)

    matched = [
        rule
        for rule in FALLBACK_RULES
        if rule["tokens"] & tokens
    ]

    if matched:
        first = matched[0]["interpretation"]
    else:
        first = (
            "The recorded chain contains activity requiring "
            "further forensic review."
        )

    other_labels = [
        rule["label"]
        for rule in matched[1:]
    ]

    if other_labels:

        if len(other_labels) == 1:
            listed = other_labels[0]
        else:
            listed = (
                ", ".join(other_labels[:-1])
                + " and "
                + other_labels[-1]
            )

        second = (
            f"The chain also records {listed}, which should be "
            "correlated with the surrounding activity."
        )

    else:
        second = (
            "The available evidence should be corroborated "
            "before drawing conclusions."
        )

    uncertainties = [
        rule["uncertainty"]
        for rule in matched[:2]
    ]

    validations = [
        rule["validation"]
        for rule in matched[:2]
    ]

    for item in GENERIC_UNCERTAINTIES:
        if len(uncertainties) < 2:
            uncertainties.append(item)

    for item in GENERIC_VALIDATIONS:
        if len(validations) < 2:
            validations.append(item)

    return f"""## Chain-specific interpretation
{first} {second}

## Important uncertainties
- {uncertainties[0]}
- {uncertainties[1]}

## Suggested evidence validation
- {validations[0]}
- {validations[1]}
"""


# ============================================================
# OLLAMA GENERATION
# ============================================================

def _failure(message: str) -> dict[str, Any]:
    return {
        "success": False,
        "text": "",
        "done": False,
        "done_reason": "",
        "error": message,
        "total_duration": None,
        "eval_count": None,
    }


def generate_with_ollama(
    prompt: str,
    timeout: int = OLLAMA_TIMEOUT,
) -> dict[str, Any]:
    """Generate an interpretation using the local Ollama model."""

    payload = {
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "stream": False,
        "keep_alive": "5m",
        "options": {
            "temperature": 0.1,
            "seed": 42,
            "num_predict": OLLAMA_MAX_OUTPUT,
            "num_ctx": OLLAMA_CONTEXT_SIZE,
            "repeat_penalty": 1.15,
        },
    }

    request = urllib.request.Request(
        OLLAMA_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:

        with urllib.request.urlopen(
            request,
            timeout=timeout,
        ) as response:

            data = json.loads(
                response.read().decode("utf-8")
            )

        return {
            "success": True,
            "text": data.get("response", ""),
            "done": data.get("done", False),
            "done_reason": data.get("done_reason", ""),
            "error": None,
            "total_duration": data.get("total_duration"),
            "eval_count": data.get("eval_count"),
        }

    except urllib.error.HTTPError as exc:

        details = exc.read().decode(
            "utf-8",
            errors="replace",
        )

        return _failure(
            f"Ollama HTTP error {exc.code}: {details}"
        )

    except (TimeoutError, socket.timeout):
        return _failure("Ollama request timed out.")

    except urllib.error.URLError as exc:

        if isinstance(
            exc.reason,
            (TimeoutError, socket.timeout),
        ):
            return _failure("Ollama request timed out.")

        return _failure(f"Cannot connect to Ollama: {exc}")

    except json.JSONDecodeError:
        return _failure("Ollama returned invalid JSON.")

    except Exception as exc:
        return _failure(str(exc))


def generation_is_complete(
    generation: dict[str, Any],
) -> bool:
    return (
        bool(generation.get("done"))
        and generation.get("done_reason") != "length"
    )


def combine_generation_metrics(
    attempts: list[dict[str, Any]],
) -> dict[str, Any]:
    successful = [
        item for item in attempts
        if item.get("success")
    ]

    return {
        "attempt_count": len(attempts),
        "successful_attempt_count": len(successful),
        "total_eval_count": sum(
            item.get("eval_count") or 0
            for item in successful
        ),
    }


# ============================================================
# PER-CHAIN AI GENERATION
# ============================================================

def generate_chain_interpretations(
    chains: list[dict[str, Any]],
) -> dict[str, Any]:
    """Generate separate AI interpretations with safe fallbacks."""

    results = []
    attempts = []

    chain_ids = [
        str(chain.get("chain_id", ""))
        for chain in chains
    ]

    fallback_count = 0
    ollama_unavailable = False

    for index, chain_data in enumerate(chains, start=1):

        chain_id = str(
            chain_data.get("chain_id", f"C{index:02d}")
        )

        print(f"Generating interpretation for {chain_id}...")

        context = build_chain_ai_context(chain_data)
        evidence_terms = build_evidence_terms(chain_data)
        allowed_event_types = gather_event_types(chain_data)

        other_ids = [
            item
            for item in chain_ids
            if item and item != chain_id
        ]

        accepted_text = None
        validation_message = ""

        for attempt_number in range(AI_VALIDATION_RETRIES + 1):

            if ollama_unavailable:
                break

            prompt = build_report_prompt(
                context=context,
                chain_id=chain_id,
                other_chain_ids=other_ids,
                retry=attempt_number > 0,
                validation_error=validation_message,
            )

            generation = generate_with_ollama(prompt)
            attempts.append(generation)

            if not generation.get("success"):

                validation_message = generation.get(
                    "error",
                    "AI generation failed.",
                )

                if validation_message.startswith("Cannot connect"):
                    ollama_unavailable = True

                continue

            if not generation_is_complete(generation):

                validation_message = "AI response was incomplete."
                continue

            valid, message, cleaned = validate_ai_interpretation(
                generation.get("text", ""),
                chain_id,
                other_ids,
                evidence_terms=evidence_terms,
                allowed_event_types=allowed_event_types,
            )

            if valid:
                accepted_text = cleaned[0]
                break

            validation_message = message

        if accepted_text is not None:

            results.append({
                "chain_id": chain_id,
                "source": "Ollama AI",
                "validated": True,
                "fallback_used": False,
                "interpretation": accepted_text,
                "attempt_count": (
                    min(
                        len(attempts),
                        AI_VALIDATION_RETRIES + 1,
                    )
                ),
            })

            print(f"{chain_id}: AI interpretation accepted.")

        else:

            fallback_count += 1

            results.append({
                "chain_id": chain_id,
                "source": "Evidence-grounded forensic interpretation",
                "validated": False,
                "fallback_used": True,
                "interpretation": build_evidence_grounded_fallback(
                    chain_data
                ),
                "attempt_count": 0,
            })

            print(f"{chain_id}: evidence-grounded interpretation used.")

    if fallback_count == 0:
        status = "all_chains_ai_validated"
    elif ollama_unavailable:
        status = "ai_unavailable_evidence_fallback_used"
    else:
        status = "completed_with_evidence_grounded_fallbacks"

    return {
        "success": fallback_count == 0,
        "complete": True,
        "status": status,
        "fallback_count": fallback_count,
        "chain_results": results,
        "attempts": attempts,
        "metrics": combine_generation_metrics(attempts),
    }


# ============================================================
# DETERMINISTIC OVERVIEW
# ============================================================

def build_deterministic_overview(
    chains: list[dict[str, Any]],
) -> str:
    lines = [
        "# Deterministic Investigation Overview",
        "",
        f"Total investigation chains: {len(chains)}",
        "",
    ]

    for chain in chains:

        chain_id = chain.get("chain_id", "Unknown")
        risk = chain.get(
            "risk_level",
            chain.get("severity", "Not available"),
        )

        lines.extend([
            f"## {chain_id}",
            "",
            f"- Risk classification: {risk}",
            f"- ACI score: {chain.get('aci_score', 'Not available')}",
            f"- Entity: {chain.get('entity_id', 'Not available')}",
            f"- User: {chain.get('user', 'Not available')}",
            f"- Event count: {chain.get('event_count', len(chain.get('events', [])))}",
            f"- Recorded activity: {', '.join(gather_event_types(chain)) or 'Not available'}",
            f"- Matched stages: {chain.get('matched_stages', 'Not available')}",
            f"- Missing stages: {chain.get('missing_stages', 'Not available')}",
            "",
        ])

    lines.extend([
        "## Interpretation safeguards",
        "",
        "- ACI scores support investigation prioritization; they are not attack probabilities.",
        "- Missing stages represent evidence gaps, not proof of activity.",
        "- Machine-learning anomalies require independent investigation.",
        "- AI-generated commentary is supplementary to recorded evidence.",
        "",
    ])

    return "\n".join(lines)


# ============================================================
# MACHINE LEARNING REPORT SECTION
# ============================================================

def build_ml_markdown(
    ml_information: dict[str, Any],
) -> str:
    lines = [
        "# Machine Learning Analysis",
        "",
    ]

    if not ml_information:
        lines.extend([
            "No machine-learning evaluation files were available.",
            "",
        ])
        return "\n".join(lines)

    for filename, information in ml_information.items():

        lines.extend([
            f"## {filename}",
            "",
        ])

        if information.get("error"):

            lines.append(
                f"Could not read file: {information['error']}"
            )

        elif information.get("type") == "csv":

            lines.extend([
                f"- Records: {information.get('rows', 0)}",
                f"- Columns: {', '.join(map(str, information.get('columns', [])))}",
                "",
            ])

            records = information.get("records", [])

            if records:
                lines.extend([
                    "```json",
                    pretty_json(records[:10]),
                    "```",
                    "",
                ])

        elif information.get("type") == "markdown":

            lines.extend([
                information.get("content", ""),
                "",
            ])

    lines.extend([
        "## ML limitations",
        "",
        "- Anomaly detection results are not confirmed attack labels.",
        "- Unlabelled events must not be treated as known benign events.",
        "- Model predictions should be reviewed against original forensic evidence.",
        "",
    ])

    return "\n".join(lines)


# ============================================================
# COMPLETE REPORT
# ============================================================

def build_complete_markdown(
    deterministic_report: str,
    chains: list[dict[str, Any]],
    entities: list[dict[str, Any]],
    ml_information: dict[str, Any],
    rag_information: dict[str, Any],
    ai_information: dict[str, Any],
) -> str:
    """Assemble the complete presentation-ready Markdown report."""

    lines = [
        "# Digital Forensic Investigation Report",
        "",
        f"**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        "",
        "## Executive Summary",
        "",
        (
            "This report combines deterministic forensic analysis, "
            "investigation-chain reconstruction, machine-learning "
            "anomaly detection, retrieval-augmented evidence, and "
            "AI-assisted interpretation."
        ),
        "",
        (
            "The deterministic forensic pipeline is the authoritative "
            "source of recorded facts. Machine-learning and AI results "
            "are supplementary and require investigator review."
        ),
        "",
        build_deterministic_overview(chains),
        "",
        "# Original Deterministic Forensic Report",
        "",
        deterministic_report or "No deterministic report content was available.",
        "",
        "# Entity Information",
        "",
        "The following entities were identified by the forensic pipeline.",
        "",
        "```json",
        pretty_json(entities),
        "```",
        "",
        build_ml_markdown(ml_information),
        "",
        "# RAG Evidence Retrieval",
        "",
        f"Retrieved documents: {rag_information.get('document_count', 0)}",
        "",
    ]

    for document in rag_information.get("documents", []):

        lines.extend([
            f"## Retrieved Evidence {document.get('document_number')}",
            "",
            document.get("content", ""),
            "",
            "**Source metadata**",
            "",
            "```json",
            pretty_json(document.get("metadata", {})),
            "```",
            "",
        ])

    if rag_information.get("error"):
        lines.extend([
            "RAG retrieval was unavailable for this run.",
            "",
        ])

    lines.extend([
        "# Chain-specific Investigation Interpretation",
        "",
        (
            "Each chain is interpreted independently. Where AI output "
            "does not meet the evidence and formatting requirements, "
            "a rule-based evidence-grounded interpretation is provided."
        ),
        "",
    ])

    for result in ai_information.get("chain_results", []):

        lines.extend([
            f"## Investigation Chain {result.get('chain_id')}",
            "",
            f"**Interpretation source:** {result.get('source')}",
            "",
            result.get("interpretation", ""),
            "",
        ])

    metrics = ai_information.get("metrics", {})

    lines.extend([
        "# AI Generation Summary",
        "",
        f"- Model: {OLLAMA_MODEL}",
        f"- Generation status: {ai_information.get('status')}",
        f"- Chains using evidence-grounded fallback: {ai_information.get('fallback_count', 0)}",
        f"- Generation attempts: {metrics.get('attempt_count', 0)}",
        "",
        "# Limitations and Forensic Safeguards",
        "",
        "- AI interpretations are supplementary and must be independently reviewed.",
        "- Machine-learning anomalies are not confirmed attacks.",
        "- Missing evidence must not be interpreted as proof of an event.",
        "- Original logs and artifacts should be preserved.",
        "- Findings should be validated using source-system records.",
        "",
        "# Conclusion",
        "",
        (
            "The system combines forensic event analysis, timeline "
            "reconstruction, entity correlation, anomaly detection, "
            "RAG-based evidence retrieval, and AI-assisted reporting "
            "to support digital forensic investigations."
        ),
        "",
        "---",
        "",
        "*End of Digital Forensic Investigation Report*",
        "",
    ])

    return "\n".join(lines)


# ============================================================
# MAIN REPORT GENERATOR
# ============================================================

def generate_complete_report(
    res: Any,
    output_path: Path | None = None,
) -> dict[str, Any]:
    """Generate and save the complete forensic investigation report."""

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    if output_path is None:
        output_path = (
            OUTPUT_DIR / "complete_genai_investigation_report.md"
        )

    print("=" * 70)
    print("DIGITAL FORENSIC INVESTIGATION REPORT")
    print("=" * 70)

    print("\n[1/5] Collecting investigation chains...")

    chains = collect_chain_information(res)

    print(f"Investigation chains: {len(chains)}")

    print("\n[2/5] Collecting entity information...")

    entities = collect_entity_information(res)

    print(f"Entities: {len(entities)}")

    print("\n[3/5] Collecting machine learning results...")

    ml_information = collect_ml_information()

    print(f"ML result files: {len(ml_information)}")

    print("\n[4/5] Retrieving RAG evidence...")

    rag_information = collect_rag_evidence(res)

    print(
        f"RAG documents: {rag_information.get('document_count', 0)}"
    )

    print("\n[5/5] Generating chain interpretations...")

    ai_information = generate_chain_interpretations(chains)

    print("\nPreparing deterministic forensic report...")

    deterministic_reports = []

    for index, report in enumerate(
        getattr(res, "reports", []) or [],
        start=1,
    ):

        try:
            deterministic_reports.append(
                report_to_markdown(report)
            )

        except Exception as exc:
            deterministic_reports.append(
                f"*Report section {index} could not be rendered: {exc}*"
            )

    deterministic_report = "\n\n---\n\n".join(
        deterministic_reports
    )

    complete_report = build_complete_markdown(
        deterministic_report=deterministic_report,
        chains=chains,
        entities=entities,
        ml_information=ml_information,
        rag_information=rag_information,
        ai_information=ai_information,
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    output_path.write_text(
        complete_report,
        encoding="utf-8",
    )

    print("\n" + "=" * 70)
    print("REPORT GENERATION COMPLETED")
    print("=" * 70)

    print(f"\nReport saved: {output_path}")
    print(f"Investigation chains: {len(chains)}")
    print(f"Entities: {len(entities)}")
    print(
        f"RAG documents: {rag_information.get('document_count', 0)}"
    )
    print(
        f"Evidence-grounded fallbacks: "
        f"{ai_information.get('fallback_count', 0)}"
    )
    print(
        f"Generation status: {ai_information.get('status')}"
    )

    return {
        "success": True,
        "output_path": str(output_path),
        "chain_count": len(chains),
        "entity_count": len(entities),
        "rag_document_count": rag_information.get(
            "document_count",
            0,
        ),
        "ai_generation_success": ai_information["success"],
        "ai_generation_complete": ai_information["complete"],
        "ai_generation_status": ai_information["status"],
        "ai_information": ai_information,
    }


# ============================================================
# STANDALONE EXECUTION
# ============================================================

def main() -> None:
    """Run the sample forensic pipeline and generate the report."""

    from forensic.pipeline import run_on_samples

    print("\nRunning forensic pipeline...\n")

    res = run_on_samples()

    print("\nPipeline results:")
    print(f"Events: {len(res.events)}")
    print(f"Entities: {len(res.entities)}")
    print(f"Chains: {len(res.chains)}")

    print("\nGenerating complete investigation report...\n")

    generate_complete_report(res)


if __name__ == "__main__":
    main()
