
"""
Local TF-IDF vector search for forensic RAG documents.
"""

import pickle
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from rag.document_builder import build_evidence_documents


INDEX_PATH = Path("outputs/rag_index.pkl")


class ForensicVectorStore:

    def __init__(self):
        self.vectorizer = TfidfVectorizer(
            stop_words="english",
            ngram_range=(1, 2),
            max_features=10000
        )

        self.documents = []
        self.vectors = None

    def build(self, documents):
        """Convert evidence documents into TF-IDF vectors."""

        if not documents:
            raise ValueError("No documents provided.")

        self.documents = documents

        texts = [
            document["text"]
            for document in documents
        ]

        self.vectors = self.vectorizer.fit_transform(texts)

        return self.vectors.shape

    def search(self, query, top_k=5):
        """Retrieve the most relevant evidence documents."""

        if self.vectors is None:
            raise ValueError("Vector store has not been built.")

        if not query or not query.strip():
            return []

        query_vector = self.vectorizer.transform([query])

        scores = cosine_similarity(
            query_vector,
            self.vectors
        ).flatten()

        ranked_indices = scores.argsort()[::-1][:top_k]

        results = []

        for index in ranked_indices:

            score = float(scores[index])

            if score <= 0:
                continue

            document = self.documents[index]

            results.append({
                "id": document["id"],
                "text": document["text"],
                "metadata": document["metadata"],
                "score": score
            })

        return results

    def save(self, path=INDEX_PATH):
        """Persist the vector store locally."""

        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)

        with path.open("wb") as file:
            pickle.dump({
                "vectorizer": self.vectorizer,
                "documents": self.documents,
                "vectors": self.vectors
            }, file)

    @classmethod
    def load(cls, path=INDEX_PATH):
        """Load a previously saved vector store."""

        path = Path(path)

        if not path.exists():
            raise FileNotFoundError(
                f"Vector index not found: {path}"
            )

        with path.open("rb") as file:
            saved_data = pickle.load(file)

        store = cls()
        store.vectorizer = saved_data["vectorizer"]
        store.documents = saved_data["documents"]
        store.vectors = saved_data["vectors"]

        return store


def build_vector_store():
    """Build and save the forensic evidence index."""

    documents = build_evidence_documents()

    store = ForensicVectorStore()

    shape = store.build(documents)

    store.save()

    print("FORENSIC VECTOR STORE")
    print("=====================")
    print(f"Documents indexed: {len(documents)}")
    print(f"Vector dimensions: {shape[1]}")
    print(f"Index saved: {INDEX_PATH}")

    return store


if __name__ == "__main__":

    store = build_vector_store()

    query = "Which events indicate credential theft?"

    print("\nTEST SEARCH")
    print("===========")
    print(f"Question: {query}")

    results = store.search(query, top_k=5)

    for result in results:
        print(
            f"\nDocument: {result['id']}"
            f"\nScore: {result['score']:.4f}"
            f"\nMetadata: {result['metadata']}"
        )
