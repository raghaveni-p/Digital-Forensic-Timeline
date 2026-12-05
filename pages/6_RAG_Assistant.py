
"""
Streamlit RAG Assistant page.

Features:
1. Accept forensic investigation questions.
2. Retrieve relevant forensic evidence.
3. Generate answers using local Ollama.
4. Display retrieved source documents and relevance scores.
5. Preserve question history during the session.
"""

import streamlit as st

from rag.assistant import ForensicAssistant


# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="RAG Assistant",
    page_icon="🤖",
    layout="wide"
)


# --------------------------------------------------
# LOAD RAG ASSISTANT
# --------------------------------------------------

@st.cache_resource
def load_assistant():
    """Load the RAG assistant once and reuse it."""

    return ForensicAssistant()


# --------------------------------------------------
# PAGE HEADER
# --------------------------------------------------

st.title("🤖 Forensic RAG Assistant")

st.write(
    "Ask questions about forensic events, "
    "investigation chains, suspicious activities, "
    "and retrieved evidence."
)

st.caption(
    "Powered by TF-IDF retrieval and the local "
    "Qwen 2.5 1.5B model through Ollama."
)

st.divider()


# --------------------------------------------------
# SESSION STATE
# --------------------------------------------------

if "rag_history" not in st.session_state:
    st.session_state.rag_history = []


# --------------------------------------------------
# LOAD ASSISTANT
# --------------------------------------------------

try:

    assistant = load_assistant()

except Exception as error:

    st.error(
        "Could not load the RAG assistant."
    )

    st.exception(error)

    st.stop()


# --------------------------------------------------
# OLLAMA STATUS
# --------------------------------------------------

with st.expander("About the RAG system"):

    st.write("**Retrieval:** TF-IDF and cosine similarity")

    st.write("**Language model:** Qwen 2.5 1.5B")

    st.write("**LLM runtime:** Local Ollama")

    st.write("**Minimum retrieval relevance:** 0.05")

    st.info(
        "Retrieved evidence supports the answer, "
        "but model-generated interpretations must "
        "still be verified against original records."
    )


# --------------------------------------------------
# QUESTION INPUT
# --------------------------------------------------

st.subheader("Ask a forensic question")

with st.form("rag_question_form"):

    question = st.text_area(
        "Investigation question",
        placeholder=(
            "Example: What does a CREDENTIAL_DUMP "
            "event involving lsass.exe indicate?"
        ),
        height=100
    )

    submitted = st.form_submit_button(
        "Generate Answer",
        type="primary",
        use_container_width=True
    )


# --------------------------------------------------
# PROCESS QUESTION
# --------------------------------------------------

if submitted:

    if not question.strip():

        st.warning(
            "Please enter a forensic question."
        )

    else:

        with st.spinner(
            "Retrieving evidence and generating answer..."
        ):

            try:

                response = assistant.answer(
                    question=question.strip(),
                    top_k=5
                )

                st.session_state.rag_history.insert(
                    0,
                    response
                )

            except Exception as error:

                st.error(
                    "An error occurred while processing "
                    "your question."
                )

                st.exception(error)


# --------------------------------------------------
# DISPLAY LATEST ANSWER
# --------------------------------------------------

if st.session_state.rag_history:

    st.divider()

    st.subheader("Investigation Answer")

    for index, response in enumerate(
        st.session_state.rag_history
    ):

        with st.container(border=True):

            st.markdown(
                f"**Question:** {response['question']}"
            )

            st.markdown(response["answer"])

            st.divider()

            # --------------------------------------
            # RETRIEVED SOURCES
            # --------------------------------------

            sources = response.get("sources", [])

            st.markdown("#### Retrieved Evidence Sources")

            if sources:

                for source in sources:

                    metadata = source.get(
                        "metadata",
                        {}
                    )

                    source_id = source.get(
                        "id",
                        "Unknown"
                    )

                    score = source.get(
                        "score",
                        0.0
                    )

                    source_type = metadata.get(
                        "type",
                        "Unknown"
                    )

                    with st.expander(
                        f"{source_id} | "
                        f"Relevance: {score:.4f}"
                    ):

                        st.write(
                            f"**Document ID:** {source_id}"
                        )

                        st.write(
                            f"**Document Type:** {source_type}"
                        )

                        st.write(
                            f"**Relevance Score:** {score:.4f}"
                        )

            else:

                st.info(
                    "No relevant evidence sources were retrieved."
                )


# --------------------------------------------------
# CLEAR HISTORY
# --------------------------------------------------

if st.session_state.rag_history:

    st.divider()

    if st.button(
        "Clear Question History",
        use_container_width=True
    ):

        st.session_state.rag_history = []

        st.rerun()
