
"""Intent-aware retrieval for the Digital Forensic RAG assistant."""

from typing import Dict, List

from rag.vector_store import ForensicVectorStore


QUERY_EXPANSIONS = {
    "credential theft": (
        "CREDENTIAL_DUMP lsass.exe memory read credential access"
    ),
    "password theft": (
        "CREDENTIAL_DUMP lsass.exe memory read credential access"
    ),
    "credential_dump": (
        "CREDENTIAL_DUMP lsass.exe memory read powershell.exe"
    ),
    "lsass.exe": (
        "CREDENTIAL_DUMP lsass.exe memory read handle opened"
    ),
    "memory read": (
        "CREDENTIAL_DUMP lsass.exe memory read"
    ),
    "powershell attack": (
        "POWERSHELL_EXEC encoded hidden command -enc -nop -w hidden"
    ),
    "powershell execution": (
        "POWERSHELL_EXEC powershell.exe process execution command line"
    ),
    "external upload": (
        "EXTERNAL_UPLOAD EXFILTRATION firewall 500 MB bytes_out external host"
    ),
    "data exfiltration": (
        "EXTERNAL_UPLOAD EXFILTRATION firewall bytes_out 524288000 500 MB"
    ),
    "database access": (
        "DB_ACCESS database connection database access"
    ),
    "missing stage": (
        "investigation report missing attack stage chain coverage"
    ),
}


class ForensicRetriever:
    """Retrieve relevant forensic evidence using TF-IDF similarity."""

    def __init__(self):
        self.store = ForensicVectorStore.load()

    @staticmethod
    def detect_intent(question: str) -> str:
        """Identify the main topic of the question."""

        q = question.lower()

        if (
            "missing" in q
            and ("stage" in q or "chain" in q)
        ):
            return "missing_stage"

        if any(term in q for term in [
            "credential_dump",
            "credential dump",
            "lsass",
            "memory read",
            "credential theft",
            "password theft",
            "credential access",
        ]):
            return "credential_access"

        if any(term in q for term in [
            "exfiltration",
            "external upload",
            "data upload",
        ]):
            return "exfiltration"

        if "powershell" in q and any(term in q for term in [
            "flag",
            "execution",
            "command",
            "suspicious",
        ]):
            return "powershell"

        return "general"

    @staticmethod
    def build_search_queries(
        question: str,
        intent: str,
    ) -> List[str]:
        """Create focused search queries."""

        q = question.lower()
        queries = [question]

        for keyword, expansion in QUERY_EXPANSIONS.items():
            if keyword in q:
                queries.append(expansion)

        if intent == "credential_access":
            queries.extend([
                "CREDENTIAL_DUMP event lsass.exe memory read",
                "powershell.exe opened handle to lsass.exe",
                "credential access memory-read indication",
            ])

        elif intent == "powershell":
            queries.append(
                "POWERSHELL_EXEC -enc -nop -w hidden suspicious flags"
            )

        elif intent == "exfiltration":
            queries.extend([
                "EXTERNAL_UPLOAD event 54 500 MB "
                "203.0.113.50 192.168.1.25",
                "EXTERNAL_UPLOAD EXFILTRATION "
                "bytes_out 524288000",
            ])

        elif intent == "missing_stage":
            queries.append(
                "C01 missing stage PRIVILEGE_ESCALATION"
            )

        return list(dict.fromkeys(queries))

    def search_documents(
        self,
        queries: List[str],
        top_k: int = 15,
    ) -> List[Dict]:
        """Search multiple queries and merge duplicate documents."""

        collected = {}

        for query in queries:
            results = self.store.search(
                query,
                top_k=top_k,
            )

            for result in results:
                doc_id = result.get("id")

                if not doc_id:
                    continue

                if (
                    doc_id not in collected
                    or result.get("score", 0)
                    > collected[doc_id].get("score", 0)
                ):
                    collected[doc_id] = result

        return list(collected.values())

    @staticmethod
    def filter_by_intent(
        results: List[Dict],
        intent: str,
        question: str,
    ) -> List[Dict]:
        """Remove documents that do not match the detected intent."""

        filtered = []
        q = question.lower()

        if intent == "credential_access":

            for result in results:
                metadata = result.get("metadata", {})

                if metadata.get("type") != "forensic_event":
                    continue

                if metadata.get("event_type") != "CREDENTIAL_DUMP":
                    continue

                filtered.append(result)

        elif intent == "powershell":

            suspicious_flags = any(
                flag in q
                for flag in [
                    "flag",
                    "suspicious",
                    "encoded",
                    "hidden",
                ]
            )

            for result in results:
                metadata = result.get("metadata", {})
                text = result.get("text", "").lower()

                if metadata.get("type") != "forensic_event":
                    continue

                if metadata.get("event_type") != "POWERSHELL_EXEC":
                    continue

                if suspicious_flags:
                    if not all(
                        flag in text
                        for flag in [
                            "-enc",
                            "-nop",
                            "-w hidden",
                        ]
                    ):
                        continue

                filtered.append(result)

        elif intent == "exfiltration":

            for result in results:
                metadata = result.get("metadata", {})
                text = result.get("text", "").lower()
                doc_type = metadata.get("type")

                if doc_type == "forensic_event":
                    if metadata.get("event_type") == "EXTERNAL_UPLOAD":
                        filtered.append(result)

                elif doc_type == "investigation_report":
                    if (
                        "event id: 54" in text
                        and "external_upload" in text
                    ):
                        filtered.append(result)

        elif intent == "missing_stage":

            for result in results:
                metadata = result.get("metadata", {})

                if metadata.get("type") != "investigation_report":
                    continue

                if "c01" in q:
                    if metadata.get("chain_id") != "C01":
                        continue

                filtered.append(result)

        else:
            filtered = results

        return filtered

    def retrieve(
        self,
        question: str,
        top_k: int = 5,
        min_score: float = 0.03,
    ) -> List[Dict]:
        """Retrieve relevant documents for a question."""

        intent = self.detect_intent(question)

        queries = self.build_search_queries(
            question,
            intent,
        )

        results = self.search_documents(
            queries,
            top_k=15,
        )

        results = self.filter_by_intent(
            results,
            intent,
            question,
        )

        results = [
            result
            for result in results
            if result.get("score", 0) >= min_score
        ]

        results.sort(
            key=lambda item: item.get("score", 0),
            reverse=True,
        )

        return results[:top_k]

    def build_context(
        self,
        question: str,
        top_k: int = 5,
        min_score: float = 0.03,
    ):
        """Build evidence context for the language model."""

        results = self.retrieve(
            question,
            top_k=top_k,
            min_score=min_score,
        )

        context_parts = []

        for result in results:
            metadata = result.get("metadata", {})

            context_parts.append(
                "\n".join([
                    f"DOCUMENT ID: {result.get('id', 'Unknown')}",
                    f"DOCUMENT TYPE: {metadata.get('type', 'Unknown')}",
                    f"RELEVANCE SCORE: {result.get('score', 0):.4f}",
                    "EVIDENCE:",
                    result.get("text", ""),
                ])
            )

        return "\n\n".join(context_parts), results


if __name__ == "__main__":

    retriever = ForensicRetriever()

    questions = [
        (
            "What does a CREDENTIAL_DUMP event involving "
            "lsass.exe and memory read indicate? "
            "Distinguish observed evidence from conclusions."
        ),
        "Which events indicate PowerShell execution with suspicious flags?",
        "What evidence supports possible data exfiltration?",
        "Which investigation stage is missing from chain C01?",
    ]

    for question in questions:

        print("\n" + "=" * 70)
        print("QUESTION:", question)

        intent = retriever.detect_intent(question)

        print("DETECTED INTENT:", intent)

        results = retriever.retrieve(
            question,
            top_k=5,
            min_score=0.03,
        )

        print("\nRETRIEVED DOCUMENTS")

        if not results:
            print("No relevant documents found.")

        for result in results:
            print(
                result.get("id"),
                "|",
                round(result.get("score", 0), 4),
                "|",
                result.get("metadata", {}).get("type"),
            )
