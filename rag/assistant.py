
"""Evidence-grounded RAG assistant for digital forensic investigations."""

import json
import re
import urllib.error
import urllib.request

from rag.retriever import ForensicRetriever


# ---------------------------------------------------------
# CONFIGURATION
# ---------------------------------------------------------

OLLAMA_URL = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "qwen2.5:1.5b"

OLLAMA_TIMEOUT = 240
MIN_RELEVANCE_SCORE = 0.03
DEFAULT_TOP_K = 5


# ---------------------------------------------------------
# INTENT DETECTION
# ---------------------------------------------------------

def detect_intent(question):
    """Identify the main forensic investigation question type."""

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


# ---------------------------------------------------------
# SYSTEM PROMPT
# ---------------------------------------------------------

SYSTEM_PROMPT = """
You are a digital forensic investigation assistant.

Your task is to explain forensic evidence accurately and objectively.

STRICT RULES:

1. Use only facts explicitly present in the supplied forensic evidence.
2. Never invent event IDs, timestamps, IP addresses, users, processes,
   commands, or investigation stages.
3. Clearly distinguish observed evidence from possible interpretation.
4. Do not describe suspicious activity as confirmed malicious activity
   unless the evidence explicitly establishes that conclusion.
5. Do not infer causation merely because events share an IP address,
   user, host, or entity.
6. Do not introduce unrelated events or investigation stages.
7. If information is unavailable, explicitly say it is not available.
8. Do not claim that files were stolen, credentials were extracted,
   or data was compromised unless the evidence proves it.
9. Keep the answer concise and specific to the question.
10. Never invent investigation findings or recommendations.

IMPORTANT:
A large outbound network transfer can support possible data exfiltration,
but does not independently prove that sensitive data was transferred
or that the transfer was unauthorized.

Port 443 is commonly used for HTTPS. The port number alone does not
establish whether transferred data was sensitive or malicious.

Use exactly these four headings:

### Observed Evidence
### Possible Interpretation
### What Is Not Proven
### Recommended Investigation
"""


# ---------------------------------------------------------
# INTENT-SPECIFIC INSTRUCTIONS
# ---------------------------------------------------------

INTENT_INSTRUCTIONS = {

    "exfiltration": """
QUESTION TYPE: POSSIBLE DATA EXFILTRATION

Focus only on the external upload evidence relevant to the question.

Discuss only facts explicitly available in the evidence:
- Source IP address
- Destination IP address
- Destination port
- Outbound transfer volume
- Timestamp, if available

Interpretation:
- A large outbound transfer to an external host may indicate
  possible data exfiltration.
- Do not call it confirmed data theft.
- Do not assume the transferred data was sensitive.
- Do not assume the transfer was unauthorized.
- Port 443 is commonly used for HTTPS.
- Port 443 does NOT prove that data was sensitive,
  confidential, malicious, or stolen.
- HTTPS usage does not establish the contents or purpose
  of the transferred data.
- Do not describe the transfer as definitely malicious.

What Is Not Proven:
- The actual contents of the transferred data.
- Whether the transfer was authorized.
- Whether sensitive information was disclosed.
- The identity or intent of the person responsible.

Do not discuss initial access, credential theft, PowerShell,
privilege escalation, or lateral movement unless explicitly asked.

Recommended Investigation:
- Review firewall and network traffic records.
- Identify the application or process responsible for the transfer.
- Examine available file-transfer and endpoint records.
- Verify whether the destination and transfer were authorized.
""",

    "powershell": """
QUESTION TYPE: POWERSHELL EXECUTION

Focus only on the relevant PowerShell event.

Discuss:
- Event ID
- Timestamp, if available
- Host and user, if available
- Process name
- Recorded command line
- Suspicious flags explicitly present in the evidence

Explain that flags such as -enc, -nop, and -w hidden
can be associated with suspicious PowerShell execution.

Do not claim that an encoded command successfully executed
unless the evidence establishes successful execution.

Do not discuss LSASS, credential dumping, or external uploads
unless explicitly asked.

Recommended Investigation:
- Preserve the original command line.
- Decode the encoded command in a controlled forensic environment.
- Review related process creation and PowerShell logs.
""",

    "credential_access": """
QUESTION TYPE: POSSIBLE CREDENTIAL ACCESS

Focus only on the relevant CREDENTIAL_DUMP event.

If the evidence describes powershell.exe opening a handle
to lsass.exe with a memory-read indication, explain exactly that.

A handle-opening or memory-read indication does not by itself
prove that LSASS memory was successfully read or that credentials
were extracted.

Do not claim confirmed credential theft.
Do not discuss external uploads or unrelated events unless asked.

Recommended Investigation:
- Preserve the relevant Sysmon records.
- Review process access details and related endpoint telemetry.
- Examine surrounding process activity.
- Look for independent evidence of credential extraction.
""",

    "missing_stage": """
QUESTION TYPE: MISSING INVESTIGATION STAGE

Use the relevant investigation report.

Identify the stage explicitly marked as missing.
Explain that a missing stage is a gap in the reconstructed evidence.

Do not claim that the missing stage definitely occurred.
Do not invent an event ID for the missing stage.
Do not treat a confidence score as proof that the stage occurred.

Recommended Investigation:
- Identify what additional logs or telemetry could help establish
  whether the missing stage occurred.
- Keep recommendations separate from observed evidence.
""",

    "general": """
QUESTION TYPE: GENERAL FORENSIC QUESTION

Answer only the question asked.
Use the supplied evidence and distinguish observations from
interpretations.
Do not introduce unrelated events or conclusions.
"""
}


# ---------------------------------------------------------
# INITIALIZE RETRIEVER
# ---------------------------------------------------------

retriever = ForensicRetriever()


# ---------------------------------------------------------
# CONTEXT SANITIZATION
# ---------------------------------------------------------

def sanitize_context(context):
    """
    Remove recommendation and evidence-source sections from
    retrieved investigation reports.
    """

    if not context:
        return ""

    lines = context.splitlines()
    cleaned_lines = []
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

        cleaned_lines.append(line)

    return "\n".join(cleaned_lines).strip()


# ---------------------------------------------------------
# FILTER RESULTS BY INTENT
# ---------------------------------------------------------

def filter_results_by_intent(results, intent, question=""):
    """
    Keep only documents relevant to the detected question intent.
    """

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

        # If the question specifies a chain, retain that chain only.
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


# ---------------------------------------------------------
# FILTER CONTEXT BY SOURCE IDS
# ---------------------------------------------------------

def filter_context_by_sources(context, results):
    """
    Keep context blocks belonging to the selected source IDs.
    """

    if not context or not results:
        return ""

    allowed_ids = {
        item.get("id")
        for item in results
        if item.get("id")
    }

    if not allowed_ids:
        return ""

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

        if match:
            document_id = match.group(1).strip()

            if document_id in allowed_ids:
                filtered_blocks.append(block.strip())

    return "\n\n".join(filtered_blocks).strip()


# ---------------------------------------------------------
# EXTRACT MISSING STAGE FROM INVESTIGATION REPORT
# ---------------------------------------------------------

def extract_missing_stage(context):
    """
    Extract a stage explicitly identified as missing in a report.

    This avoids depending on the language model to identify
    a structured investigation finding.
    """

    if not context:
        return None

    lines = context.splitlines()

    stage_pattern = re.compile(
        r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b"
    )

    # First, inspect lines explicitly mentioning a missing stage.
    for index, line in enumerate(lines):

        if (
            "missing" in line.lower()
            and "stage" in line.lower()
        ):

            # Check this line and the next few lines.
            nearby_text = "\n".join(
                lines[index:index + 4]
            )

            candidates = stage_pattern.findall(
                nearby_text.upper()
            )

            # Exclude generic labels.
            candidates = [
                candidate for candidate in candidates
                if candidate not in {
                    "MISSING_STAGE",
                    "INVESTIGATION_STAGE"
                }
            ]

            if candidates:
                return candidates[0]

    # Second, inspect text immediately following a missing-stage marker.
    marker = re.search(
        r"missing.{0,30}stage",
        context,
        flags=re.IGNORECASE | re.DOTALL
    )

    if marker:

        nearby_text = context[
            marker.end():marker.end() + 300
        ]

        candidates = stage_pattern.findall(
            nearby_text.upper()
        )

        candidates = [
            candidate for candidate in candidates
            if candidate not in {
                "MISSING_STAGE",
                "INVESTIGATION_STAGE"
            }
        ]

        if candidates:
            return candidates[0]

    return None


# ---------------------------------------------------------
# BUILD DETERMINISTIC MISSING-STAGE ANSWER
# ---------------------------------------------------------

def build_missing_stage_answer(context, sources):
    """
    Build a direct answer from the investigation report.

    The missing stage is extracted from report evidence,
    not generated or guessed by Ollama.
    """

    missing_stage = extract_missing_stage(context)

    if not missing_stage:

        return (
            "### Observed Evidence\n"
            "The relevant investigation report was retrieved, "
            "but its missing-stage finding could not be extracted "
            "reliably.\n\n"
            "### Possible Interpretation\n"
            "The available report text is insufficient to identify "
            "the missing stage with confidence.\n\n"
            "### What Is Not Proven\n"
            "No missing investigation stage can be confirmed from "
            "the extracted report text.\n\n"
            "### Recommended Investigation\n"
            "Inspect the missing-stage section of the original "
            "investigation report and verify its structured finding."
        )

    # Extract confidence if it appears near the missing stage.
    confidence = None

    stage_position = context.upper().find(missing_stage)

    if stage_position >= 0:

        nearby_text = context[
            stage_position:stage_position + 180
        ]

        confidence_match = re.search(
            r"confidence\s*[:=]?\s*(0?\.\d+|1(?:\.0+)?)",
            nearby_text,
            flags=re.IGNORECASE
        )

        if confidence_match:
            confidence = confidence_match.group(1)

    confidence_text = ""

    if confidence:
        confidence_text = (
            f"\n- Reported missing-stage confidence: {confidence}"
        )

    return (
        "### Observed Evidence\n"
        f"- The investigation report identifies "
        f"**{missing_stage}** as the missing stage."
        f"{confidence_text}\n\n"

        "### Possible Interpretation\n"
        f"- The reconstructed chain contains an evidence gap "
        f"at the **{missing_stage}** stage.\n"
        "- Additional evidence may be needed to determine "
        "whether this activity occurred.\n\n"

        "### What Is Not Proven\n"
        f"- The missing-stage finding does not prove that "
        f"{missing_stage} actually occurred.\n"
        "- It does not establish that the activity was performed "
        "successfully or by a particular person.\n\n"

        "### Recommended Investigation\n"
        "- Review Windows Security audit logs for privilege-use "
        "and account privilege changes.\n"
        "- Examine process creation and endpoint telemetry "
        "for evidence of elevated execution.\n"
        "- Correlate any additional findings with the existing "
        "investigation timeline."
    )


# ---------------------------------------------------------
# BUILD QUESTION-SPECIFIC PROMPT
# ---------------------------------------------------------

def build_prompt(question, context, intent):
    """Build an intent-specific prompt."""

    intent_instruction = INTENT_INSTRUCTIONS.get(
        intent,
        INTENT_INSTRUCTIONS["general"]
    )

    return f"""
{SYSTEM_PROMPT}

{intent_instruction}

FORENSIC EVIDENCE:
-----------------

{context}

INVESTIGATION QUESTION:
-----------------------

{question}

Write the answer using exactly the four required headings.

Do not add facts that are not present in the evidence.
Do not discuss unrelated events.
"""


# ---------------------------------------------------------
# VALIDATE GENERATED ANSWER
# ---------------------------------------------------------

def validate_generated_answer(generated_answer, intent):
    """
    Correct a known unsupported inference in exfiltration answers.

    Port 443 alone cannot establish data sensitivity.
    """

    if not generated_answer:
        return generated_answer

    if intent != "exfiltration":
        return generated_answer

    lines = generated_answer.splitlines()
    validated_lines = []

    unsupported_patterns = [
        r"port 443.{0,100}(sensitive|confidential)",
        r"(sensitive|confidential).{0,100}port 443",
        r"indicating that the data is likely sensitive",
        r"which means the data is sensitive"
    ]

    for line in lines:

        normalized = line.lower()

        if any(
            re.search(pattern, normalized)
            for pattern in unsupported_patterns
        ):
            continue

        validated_lines.append(line)

    result = "\n".join(validated_lines).strip()

    if "443" in result:

        clarification = (
            "Port 443 is commonly used for HTTPS. "
            "The port number alone does not establish "
            "the sensitivity or contents of the transferred data."
        )

        if clarification.lower() not in result.lower():

            result = result.replace(
                "### What Is Not Proven",
                clarification + "\n\n### What Is Not Proven",
                1
            )

    return result


# ---------------------------------------------------------
# OLLAMA GENERATION
# ---------------------------------------------------------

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
            "num_predict": 450,
            "num_ctx": 2048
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

            response_data = json.loads(
                response.read().decode("utf-8")
            )

            return response_data.get(
                "response",
                "The model returned an empty response."
            ).strip()

    except urllib.error.URLError as error:
        return (
            "Unable to connect to Ollama. "
            "Make sure Ollama is running and the model is installed. "
            f"Details: {error}"
        )

    except TimeoutError:
        return (
            "The Ollama request timed out. "
            "Check that Ollama is running and try again."
        )

    except Exception as error:
        return (
            "An error occurred while generating the answer: "
            f"{error}"
        )


# ---------------------------------------------------------
# MAIN ANSWER FUNCTION
# ---------------------------------------------------------

def answer(
    question,
    top_k=DEFAULT_TOP_K,
    min_score=MIN_RELEVANCE_SCORE
):
    """
    Retrieve forensic documents and generate an evidence-grounded answer.
    """

    if not question or not question.strip():
        return {
            "question": question,
            "answer": "Please enter an investigation question.",
            "sources": []
        }

    question = question.strip()

    # Step 1: Detect question intent.
    intent = detect_intent(question)

    # Step 2: Retrieve relevant documents.
    context, results = retriever.build_context(
        question,
        top_k=top_k,
        min_score=min_score
    )

    # Step 3: Filter retrieved sources by intent.
    filtered_results = filter_results_by_intent(
        results,
        intent,
        question
    )

    # Step 4: Check whether relevant evidence exists.
    if not filtered_results:
        return {
            "question": question,
            "answer": (
                "I could not retrieve sufficiently relevant forensic "
                "evidence to answer this question. Please try a more "
                "specific question or verify that the RAG index "
                "has been built."
            ),
            "sources": []
        }

    # Step 5: Keep only context belonging to filtered sources.
    context = filter_context_by_sources(
        context,
        filtered_results
    )

    # Step 6: Remove report recommendations and evidence-source sections.
    context = sanitize_context(context)

    if not context:
        return {
            "question": question,
            "answer": (
                "Relevant documents were retrieved, but their evidence "
                "could not be prepared for the assistant. "
                "Please check the document format returned by the retriever."
            ),
            "sources": []
        }

    # Step 7: Handle missing-stage questions deterministically.
    # This avoids asking a small language model to infer a
    # structured finding already present in the investigation report.
    if intent == "missing_stage":

        generated_answer = build_missing_stage_answer(
            context,
            filtered_results
        )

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

    # Step 8: Build intent-specific prompt for other questions.
    prompt = build_prompt(
        question,
        context,
        intent
    )

    # Step 9: Generate answer with Ollama.
    generated_answer = generate_with_ollama(prompt)

    # Step 10: Validate the generated answer.
    generated_answer = validate_generated_answer(
        generated_answer,
        intent
    )

    # Step 11: Return answer and source information.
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


# ---------------------------------------------------------
# STANDALONE TEST
# ---------------------------------------------------------

if __name__ == "__main__":

    question = (
        "Which investigation stage is missing from chain C01?"
    )

    result = answer(question)

    print("\nFORENSIC RAG ASSISTANT")
    print("=" * 60)

    print("\nQUESTION")
    print("-" * 60)
    print(result["question"])

    print("\nGENERATED ANSWER")
    print("-" * 60)
    print(result["answer"])

    print("\nRETRIEVED SOURCES")
    print("-" * 60)

    for source in result["sources"]:
        print(
            source["id"],
            "|",
            round(source["score"], 4),
            "|",
            source["metadata"]
        )
