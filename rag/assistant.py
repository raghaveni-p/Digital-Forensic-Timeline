
"""Evidence-grounded RAG assistant for digital forensic investigations."""

import json
import re
import urllib.error
import urllib.request

from rag.retriever import ForensicRetriever


# =========================================================
# CONFIGURATION
# =========================================================

OLLAMA_URL = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "qwen2.5:1.5b"

OLLAMA_TIMEOUT = 240
MIN_RELEVANCE_SCORE = 0.03
DEFAULT_TOP_K = 5

retriever = ForensicRetriever()


# =========================================================
# INTENT DETECTION
# =========================================================

def detect_intent(question):
    """Identify the forensic investigation question type."""

    q = question.lower()

    if "missing" in q and ("stage" in q or "chain" in q):
        return "missing_stage"

    if any(term in q for term in [
        "credential_dump",
        "credential dump",
        "lsass",
        "memory read",
        "credential theft",
        "password theft",
        "credential access"
    ]):
        return "credential_access"

    if any(term in q for term in [
        "exfiltration",
        "external upload",
        "data upload",
        "uploaded data"
    ]):
        return "exfiltration"

    if "powershell" in q and any(term in q for term in [
        "flag",
        "execution",
        "command",
        "suspicious"
    ]):
        return "powershell"

    return "general"


# =========================================================
# RESULT FILTERING
# =========================================================

def filter_results_by_intent(results, intent, question=""):
    """Keep only documents relevant to the detected intent."""

    if intent in (
        "exfiltration",
        "powershell",
        "credential_access"
    ):
        return [
            item for item in results
            if item.get("metadata", {}).get("type")
            == "forensic_event"
        ]

    if intent == "missing_stage":

        reports = [
            item for item in results
            if item.get("metadata", {}).get("type")
            == "investigation_report"
        ]

        chain_match = re.search(
            r"\bC\d+\b",
            question.upper()
        )

        if chain_match:
            requested_chain = chain_match.group(0)

            reports = [
                item for item in reports
                if str(
                    item.get("metadata", {}).get("chain_id", "")
                ).upper() == requested_chain
            ]

        return reports

    return results


def filter_context_by_sources(context, results):
    """Keep only the context blocks belonging to selected documents."""

    if not context or not results:
        return ""

    allowed_ids = {
        item.get("id")
        for item in results
        if item.get("id")
    }

    blocks = re.split(
        r"(?=DOCUMENT ID:)",
        context
    )

    filtered_blocks = []

    for block in blocks:

        match = re.search(
            r"DOCUMENT ID:\s*([^\s\n]+)",
            block
        )

        if match and match.group(1).strip() in allowed_ids:
            filtered_blocks.append(block.strip())

    return "\n\n".join(filtered_blocks).strip()


def sanitize_context(context):
    """Remove recommendation sections from retrieved report context."""

    if not context:
        return ""

    lines = context.splitlines()
    cleaned = []
    skip_section = False

    for line in lines:

        normalized = line.strip().lower()

        if normalized.startswith(
            ("recommendations", "evidence sources")
        ):
            skip_section = True
            continue

        if skip_section:
            if (
                normalized.startswith("#")
                or normalized.startswith("section ")
            ):
                skip_section = False
            else:
                continue

        cleaned.append(line)

    return "\n".join(cleaned).strip()


# =========================================================
# GENERIC FIELD EXTRACTION
# =========================================================

def extract_field(context, pattern, default="Not available"):
    """Extract the first matching field from retrieved evidence."""

    match = re.search(
        pattern,
        context,
        flags=re.IGNORECASE | re.MULTILINE
    )

    if match:
        return match.group(1).strip()

    return default


def extract_event_id(context):
    return extract_field(context, r"Event ID:\s*(.+)")


def extract_timestamp(context):
    return extract_field(context, r"Timestamp:\s*(.+)")


def extract_flags(context):
    """Extract suspicious PowerShell flags from the evidence."""

    match = re.search(
        r"suspicious flags\s*\[([^\]]+)\]",
        context,
        flags=re.IGNORECASE
    )

    if not match:
        return []

    return re.findall(
        r"['\"]([^'\"]+)['\"]",
        match.group(1)
    )


# =========================================================
# POWERSHELL ANSWER
# =========================================================

def build_powershell_answer(context):
    """Create a concise, deterministic PowerShell explanation."""

    event_id = extract_event_id(context)
    timestamp = extract_timestamp(context)

    host = extract_field(context, r"Host:\s*(.+)")
    user = extract_field(context, r"User:\s*(.+)")
    process = extract_field(context, r"Process:\s*(.+)")
    summary = extract_field(context, r"Summary:\s*(.+)")

    flags = extract_flags(context)

    explanations = {
        "-enc": (
            "Runs an encoded command, making the command contents "
            "less immediately readable."
        ),
        "-nop": (
            "Prevents the PowerShell profile from being loaded."
        ),
        "-w hidden": (
            "Starts PowerShell with its window hidden."
        )
    }

    evidence = [
        f"- Event ID: {event_id}",
        f"- Timestamp: {timestamp}",
        f"- Host: {host}",
        f"- User: {user}",
        f"- Process: {process}"
    ]

    if summary != "Not available":
        evidence.append(f"- Summary: {summary}")

    flag_explanations = []

    for flag in flags:
        explanation = explanations.get(
            flag.lower(),
            "A suspicious flag identified in the event."
        )

        flag_explanations.append(
            f"- `{flag}`: {explanation}"
        )

    if not flag_explanations:
        flag_explanations.append(
            "- No suspicious flags could be extracted."
        )

    return (
        "### Observed Evidence\n"
        + "\n".join(evidence)
        + "\n\n"
        "### Possible Interpretation\n"
        + "\n".join(flag_explanations)
        + "\n"
        "The combination of encoded execution, profile suppression, "
        "and a hidden window warrants investigation.\n\n"
        "### What Is Not Proven\n"
        "- The event does not establish that the encoded command "
        "successfully executed.\n"
        "- The flags alone do not prove malicious intent or "
        "successful compromise.\n\n"
        "### Recommended Investigation\n"
        "- Decode the command in a controlled forensic environment.\n"
        "- Review PowerShell and process-creation logs.\n"
        "- Correlate this event with surrounding endpoint activity."
    )


# =========================================================
# CREDENTIAL ACCESS ANSWER
# =========================================================

def build_credential_answer(context):
    """Explain LSASS access without claiming confirmed credential theft."""

    event_id = extract_event_id(context)
    timestamp = extract_timestamp(context)

    process = extract_field(context, r"Process:\s*(.+)")
    summary = extract_field(context, r"Summary:\s*(.+)")
    host = extract_field(context, r"Host:\s*(.+)")
    user = extract_field(context, r"User:\s*(.+)")

    return (
        "### Observed Evidence\n"
        f"- Event ID: {event_id}\n"
        f"- Timestamp: {timestamp}\n"
        f"- Host: {host}\n"
        f"- User: {user}\n"
        f"- Process: {process}\n"
        f"- Event summary: {summary}\n\n"
        "### Possible Interpretation\n"
        "- LSASS is a Windows process involved in local security "
        "and authentication operations.\n"
        "- A process opening a handle to LSASS with a memory-read "
        "indication can be consistent with attempted credential access.\n\n"
        "### What Is Not Proven\n"
        "- Opening a process handle does not prove that LSASS memory "
        "was successfully read.\n"
        "- The event alone does not prove that credentials were "
        "extracted or stolen.\n\n"
        "### Recommended Investigation\n"
        "- Preserve the original Sysmon event.\n"
        "- Examine process access details and related endpoint telemetry.\n"
        "- Look for independent evidence of memory access or "
        "credential extraction."
    )


# =========================================================
# EXFILTRATION ANSWER
# =========================================================

def build_exfiltration_answer(context):
    """Explain external upload evidence without overstating conclusions."""

    event_id = extract_event_id(context)
    timestamp = extract_timestamp(context)

    summary = extract_field(context, r"Summary:\s*(.+)")
    source_ip = extract_field(context, r"Source IP:\s*(.+)")
    destination_ip = extract_field(context, r"Destination IP:\s*(.+)")
    destination_port = extract_field(
        context,
        r"Destination Port:\s*(.+)"
    )

    volume = "Not available"

    volume_match = re.search(
        r"(\d+(?:\.\d+)?)\s*(MB|GB|KB|bytes?)",
        summary,
        flags=re.IGNORECASE
    )

    if volume_match:
        volume = (
            volume_match.group(1)
            + " "
            + volume_match.group(2)
        )

    if volume == "Not available":

        bytes_match = re.search(
            r"bytes_out=(\d+)",
            context,
            flags=re.IGNORECASE
        )

        if bytes_match:
            transferred_bytes = int(bytes_match.group(1))
            volume = (
                f"{transferred_bytes / (1024 * 1024):.2f} MB"
            )

    return (
        "### Observed Evidence\n"
        f"- Event ID: {event_id}\n"
        f"- Timestamp: {timestamp}\n"
        f"- Source IP: {source_ip}\n"
        f"- Destination IP: {destination_ip}\n"
        f"- Destination port: {destination_port}\n"
        f"- Outbound transfer volume: {volume}\n"
        f"- Event summary: {summary}\n\n"
        "### Possible Interpretation\n"
        "- A substantial outbound transfer to an external "
        "destination may indicate possible data exfiltration.\n"
        "- The destination and transfer volume warrant investigation.\n\n"
        "### What Is Not Proven\n"
        "- The transferred data contents are not established.\n"
        "- The evidence alone does not prove that sensitive data "
        "was transferred or that the activity was unauthorized.\n"
        "- Port 443 alone does not prove malicious activity.\n\n"
        "### Recommended Investigation\n"
        "- Review firewall and network traffic records.\n"
        "- Identify the process or application responsible.\n"
        "- Verify whether the destination and transfer were authorized.\n"
        "- Examine available file-transfer and endpoint records."
    )


# =========================================================
# MISSING STAGE EXTRACTION
# =========================================================

def extract_missing_stage(context):
    """Extract a stage explicitly identified as missing."""

    if not context:
        return None

    lines = context.splitlines()

    pattern = re.compile(
        r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b"
    )

    for index, line in enumerate(lines):

        if (
            "missing" in line.lower()
            and "stage" in line.lower()
        ):

            nearby = "\n".join(
                lines[index:index + 4]
            )

            candidates = pattern.findall(
                nearby.upper()
            )

            candidates = [
                item for item in candidates
                if item not in {
                    "MISSING_STAGE",
                    "INVESTIGATION_STAGE"
                }
            ]

            if candidates:
                return candidates[0]

    return None


def build_missing_stage_answer(context, sources):
    """Build a deterministic missing-stage answer."""

    missing_stage = extract_missing_stage(context)

    if not missing_stage:
        return (
            "### Observed Evidence\n"
            "The investigation report was retrieved, but the "
            "missing-stage finding could not be extracted reliably.\n\n"
            "### Possible Interpretation\n"
            "The available report text is insufficient to identify "
            "the missing stage.\n\n"
            "### What Is Not Proven\n"
            "No missing stage can be confirmed from the extracted text.\n\n"
            "### Recommended Investigation\n"
            "Inspect the missing-stage section of the original "
            "investigation report."
        )

    return (
        "### Observed Evidence\n"
        f"- The investigation report identifies **{missing_stage}** "
        "as the missing stage.\n\n"
        "### Possible Interpretation\n"
        f"- The reconstructed chain has an evidence gap at "
        f"the **{missing_stage}** stage.\n"
        "- Additional telemetry may help establish whether "
        "this activity occurred.\n\n"
        "### What Is Not Proven\n"
        f"- The missing-stage finding does not prove that "
        f"{missing_stage} actually occurred.\n"
        "- It does not establish successful execution or "
        "identify a responsible person.\n\n"
        "### Recommended Investigation\n"
        "- Review relevant Windows Security audit logs.\n"
        "- Examine process-creation and endpoint telemetry.\n"
        "- Correlate additional evidence with the existing timeline."
    )


# =========================================================
# OLLAMA PROMPT FOR GENERAL QUESTIONS
# =========================================================

def build_prompt(question, context, intent):
    """Build a concise prompt for general forensic questions."""

    return f"""
You are a digital forensic investigation assistant.

Answer the question using ONLY the supplied evidence.

Rules:
- Never invent facts.
- Distinguish observations from interpretations.
- Do not claim malicious activity without proof.
- Do not copy the entire evidence document.
- Do not repeat sentences.
- Keep the answer under 150 words.

Use exactly these headings:

### Observed Evidence
### Possible Interpretation
### What Is Not Proven
### Recommended Investigation

EVIDENCE:
{context}

QUESTION:
{question}

ANSWER:
"""


# =========================================================
# CLEAN GENERATED ANSWER
# =========================================================

def clean_generated_answer(text):
    """Remove duplicate lines and incomplete empty bullets."""

    if not text:
        return ""

    cleaned = []
    seen = set()

    for line in text.splitlines():

        stripped = line.strip()

        if re.fullmatch(r"[-*•]\s*", stripped):
            continue

        if not stripped:
            if cleaned and cleaned[-1] != "":
                cleaned.append("")
            continue

        normalized = re.sub(
            r"\s+",
            " ",
            stripped
        ).lower()

        if normalized in seen:
            continue

        seen.add(normalized)
        cleaned.append(stripped)

    return "\n".join(cleaned).strip()


# =========================================================
# OLLAMA GENERATION
# =========================================================

def generate_with_ollama(prompt):
    """Generate an answer using the local Ollama model."""

    payload = {
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "stream": False,
        "keep_alive": "5m",
        "options": {
            "temperature": 0.1,
            "seed": 42,
            "num_predict": 250,
            "num_ctx": 2048,
            "repeat_penalty": 1.2,
            "repeat_last_n": 128
        }
    }

    request_data = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(
        OLLAMA_URL,
        data=request_data,
        headers={
            "Content-Type": "application/json"
        },
        method="POST"
    )

    try:
        with urllib.request.urlopen(
            request,
            timeout=OLLAMA_TIMEOUT
        ) as response:

            result = json.loads(
                response.read().decode("utf-8")
            )

            generated = result.get("response", "").strip()

            return clean_generated_answer(generated)

    except urllib.error.URLError as error:
        return (
            "Unable to connect to Ollama. "
            "Make sure Ollama is running. "
            f"Details: {error}"
        )

    except TimeoutError:
        return (
            "The Ollama request timed out. "
            "Please check Ollama and try again."
        )

    except Exception as error:
        return f"Answer generation failed: {error}"


# =========================================================
# MAIN ANSWER FUNCTION
# =========================================================

def answer(
    question,
    top_k=DEFAULT_TOP_K,
    min_score=MIN_RELEVANCE_SCORE
):
    """Retrieve forensic evidence and return an answer with sources."""

    if not question or not question.strip():
        return {
            "question": question,
            "answer": "Please enter a forensic investigation question.",
            "sources": []
        }

    question = question.strip()

    # 1. Detect question intent.
    intent = detect_intent(question)

    # 2. Retrieve documents.
    context, results = retriever.build_context(
        question,
        top_k=top_k,
        min_score=min_score
    )

    # 3. Filter retrieved documents.
    filtered_results = filter_results_by_intent(
        results,
        intent,
        question
    )

    # 4. Handle missing evidence.
    if not filtered_results:
        return {
            "question": question,
            "answer": (
                "No sufficiently relevant forensic evidence "
                "was retrieved for this question."
            ),
            "sources": []
        }

    # 5. Restrict context to selected source documents.
    context = filter_context_by_sources(
        context,
        filtered_results
    )

    context = sanitize_context(context)

    if not context:
        return {
            "question": question,
            "answer": (
                "Relevant documents were retrieved, but their "
                "evidence text could not be extracted."
            ),
            "sources": []
        }

    # 6. Generate deterministic answers for known intents.
    if intent == "powershell":
        generated_answer = build_powershell_answer(context)

    elif intent == "credential_access":
        generated_answer = build_credential_answer(context)

    elif intent == "exfiltration":
        generated_answer = build_exfiltration_answer(context)

    elif intent == "missing_stage":
        generated_answer = build_missing_stage_answer(
            context,
            filtered_results
        )

    # 7. Use Ollama for other questions.
    else:
        prompt = build_prompt(
            question,
            context,
            intent
        )

        generated_answer = generate_with_ollama(prompt)

    # 8. Final cleanup.
    generated_answer = clean_generated_answer(
        generated_answer
    )

    # 9. Return the same structure used by Streamlit.
    return {
        "question": question,
        "answer": generated_answer,
        "sources": [
            {
                "id": item.get("id"),
                "score": item.get("score"),
                "metadata": item.get("metadata", {})
            }
            for item in filtered_results
        ]
    }


# =========================================================
# STANDALONE TEST
# =========================================================

if __name__ == "__main__":

    test_questions = [
        "Which events indicate PowerShell execution with suspicious flags?",
        "What does a CREDENTIAL_DUMP event involving lsass.exe indicate?",
        "What evidence supports possible data exfiltration?",
        "Which investigation stage is missing from chain C01?"
    ]

    for question in test_questions:

        result = answer(question)

        print("\n" + "=" * 70)
        print("QUESTION:", question)
        print("=" * 70)

        print(result["answer"])

        print("\nSOURCES:")

        for source in result["sources"]:
            print(
                source["id"],
                "|",
                round(source["score"], 4),
                "|",
                source["metadata"]
            )
