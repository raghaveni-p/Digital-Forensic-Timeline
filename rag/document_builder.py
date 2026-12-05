
"""
Build searchable evidence documents from saved forensic investigations.
"""

from forensic.storage import load_run


def clean(value):
    """Convert missing values into readable text."""
    if value is None:
        return "Unknown"

    try:
        if str(value).lower() in ("nan", "none", ""):
            return "Unknown"
    except Exception:
        pass

    return str(value)


def build_event_document(event):
    """Convert one forensic event into a searchable document."""

    event_id = int(event["event_id"])

    content = f"""
FORENSIC EVENT

Event ID: {event_id}
Record ID: {clean(event.get('record_id'))}
Timestamp: {clean(event.get('timestamp'))}

Source: {clean(event.get('source'))}
Event Type: {clean(event.get('event_type'))}
Attack Stage: {clean(event.get('stage'))}
Risk Classification: {clean(event.get('risk'))}

Rule: {clean(event.get('rule'))}
Summary: {clean(event.get('summary'))}

Host: {clean(event.get('host'))}
User: {clean(event.get('user'))}
Source IP: {clean(event.get('src_ip'))}
Destination IP: {clean(event.get('dst_ip'))}
Destination Port: {clean(event.get('dst_port'))}

Process: {clean(event.get('process'))}
Command Line: {clean(event.get('command_line'))}
File Path: {clean(event.get('file_path'))}

Entity ID: {clean(event.get('entity_id'))}
Entity Label: {clean(event.get('entity_label'))}
Entity Confidence: {clean(event.get('entity_confidence'))}

Raw Evidence:
{clean(event.get('raw'))}
"""

    return {
        "id": f"event_{event_id}",
        "text": content.strip(),
        "metadata": {
            "type": "forensic_event",
            "event_id": event_id,
            "timestamp": clean(event.get("timestamp")),
            "event_type": clean(event.get("event_type")),
            "stage": clean(event.get("stage")),
            "risk": clean(event.get("risk")),
            "source": clean(event.get("source")),
            "entity_id": clean(event.get("entity_id")),
        },
    }


def build_report_document(report):
    """Convert an investigation report into a searchable document."""

    chain_id = report["chain_id"]
    aci = report.get("aci", {})

    lines = [
        "FORENSIC INVESTIGATION REPORT",
        f"Chain ID: {chain_id}",
        f"Chain Length: {report.get('length', 'Unknown')}",
        f"H-Score: {report.get('h_score', 'Unknown')}",
        f"ACI Score: {aci.get('aci', 'Unknown')}",
        f"Severity: {aci.get('tier', 'Unknown')}",
        "",
        f"Investigation Window: {report.get('window', {})}",
        f"Entities: {report.get('entities', [])}",
        f"Users: {report.get('users', [])}",
        "",
        "ATTACK TEMPLATE",
        str(report.get("template", {})),
        "",
        "RECONSTRUCTED EVENTS",
    ]

    for step in report.get("steps", []):
        lines.append(
            f"Event ID: {step.get('event_id')} | "
            f"Time: {step.get('time')} | "
            f"Type: {step.get('event_type')} | "
            f"Stage: {step.get('stage')} | "
            f"Risk: {step.get('risk')} | "
            f"Summary: {step.get('summary')}"
        )

    lines.extend(["", "MISSING EVENTS"])

    for missing in report.get("missing_events", []):
        lines.append(
            f"Missing stage: {missing.get('stage')} | "
            f"Confidence: {missing.get('confidence')} | "
            f"Reason: {missing.get('reason')}"
        )

    lines.extend(["", "RECOMMENDATIONS"])

    for recommendation in report.get("recommendations", []):
        lines.append(f"- {recommendation}")

    lines.extend(["", "EVIDENCE SOURCES"])

    for source in report.get("evidence_sources", []):
        lines.append(str(source))

    return {
        "id": f"report_{chain_id}",
        "text": "\n".join(lines),
        "metadata": {
            "type": "investigation_report",
            "chain_id": chain_id,
            "aci_score": float(aci.get("aci", 0)),
            "severity": str(aci.get("tier", "Unknown")),
        },
    }


def build_evidence_documents(run_id=None):
    """
    Load a saved investigation and build searchable documents.

    Returns a list of dictionaries containing:
    id, text and metadata.
    """

    result = load_run(run_id)

    if result is None:
        raise ValueError("No saved forensic investigation was found.")

    documents = []

    # Build one document per forensic event.
    for _, event in result.events.iterrows():
        documents.append(build_event_document(event))

    # Build one document per investigation report.
    for report in result.reports:
        documents.append(build_report_document(report))

    return documents


if __name__ == "__main__":
    docs = build_evidence_documents()

    print("RAG DOCUMENT PREPARATION")
    print("========================")
    print(f"Total documents: {len(docs)}")

    event_docs = [
        doc for doc in docs
        if doc["metadata"]["type"] == "forensic_event"
    ]

    report_docs = [
        doc for doc in docs
        if doc["metadata"]["type"] == "investigation_report"
    ]

    print(f"Forensic event documents: {len(event_docs)}")
    print(f"Investigation report documents: {len(report_docs)}")

    print("\nFIRST DOCUMENT")
    print("==============")
    print(docs[0]["text"])
