"""
apexis.oracle.retriever
~~~~~~~~~~~~~~~~~~~~~~~~
TF-IDF based RAG retriever — no external model downloads needed.

Splits the OWASP knowledge base into chunks, builds a TF-IDF
matrix, retrieves top-K most relevant chunks via cosine similarity.

Why TF-IDF instead of sentence-transformers?
─────────────────────────────────────────────
For a structured security knowledge base with consistent terminology
(OWASP categories, attack names, technical terms), TF-IDF cosine
similarity performs comparably to neural embeddings.
Zero dependencies beyond sklearn — works fully offline.
"""

import re
import hashlib
import pickle
import numpy as np
from pathlib import Path
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

KNOWLEDGE_DIR = Path("oracle/knowledge_base")
INDEX_CACHE   = Path("oracle/tfidf_index.pkl")


def _load_documents() -> list[dict]:
    """Load and chunk all markdown files in the knowledge base."""
    docs = []
    for md_file in KNOWLEDGE_DIR.glob("*.md"):
        text = md_file.read_text(encoding="utf-8")
        sections = re.split(r'\n##\s+', text)
        for section in sections:
            section = section.strip()
            if len(section) < 80:
                continue
            lines = section.split('\n', 1)
            title = lines[0].strip('#').strip()
            body  = lines[1].strip() if len(lines) > 1 else section
            docs.append({
                "title":  title,
                "text":   section,
                "source": md_file.name,
            })
    return docs


class ApexisRetriever:
    """TF-IDF retriever with cosine similarity search."""

    def __init__(self):
        self.docs      = None
        self.vectorizer = None
        self.matrix     = None
        self._loaded    = False

    def _load(self):
        if self._loaded:
            return

        print("[retriever] Loading knowledge base...")
        self.docs = _load_documents()
        print(f"[retriever] {len(self.docs)} chunks loaded")

        # Fingerprint of the knowledge base text: the cached index is only
        # reused if the documents are exactly the same as when it was built.
        # (Before, an edited knowledge base kept using the stale index.)
        kb_hash = hashlib.sha256("\n".join(d["text"] for d in self.docs).encode("utf-8")).hexdigest()
        cache = None
        if INDEX_CACHE.exists():
            with open(INDEX_CACHE, "rb") as f:
                cache = pickle.load(f)
            if cache.get("kb_hash") != kb_hash:
                print("[retriever] Knowledge base changed, rebuilding index...")
                cache = None
        if cache is not None:
            self.vectorizer = cache["vectorizer"]
            self.matrix     = cache["matrix"]
        else:
            print("[retriever] Building TF-IDF index...")
            texts = [d["text"] for d in self.docs]
            self.vectorizer = TfidfVectorizer(
                ngram_range=(1, 2),
                stop_words="english",
                max_features=8000,
            )
            self.matrix = self.vectorizer.fit_transform(texts)
            INDEX_CACHE.parent.mkdir(parents=True, exist_ok=True)
            with open(INDEX_CACHE, "wb") as f:
                pickle.dump({"vectorizer": self.vectorizer, "matrix": self.matrix,
                             "kb_hash": kb_hash}, f)
            print("[retriever] Index cached ✓")

        self._loaded = True

    def retrieve(self, query: str, top_k: int = 3) -> list[dict]:
        """Return top_k most relevant knowledge chunks."""
        self._load()
        q_vec  = self.vectorizer.transform([query])
        scores = cosine_similarity(q_vec, self.matrix).flatten()
        top_idx = np.argsort(scores)[::-1][:top_k]
        return [self.docs[i] for i in top_idx if scores[i] > 0]


_retriever = None

def get_retriever() -> ApexisRetriever:
    global _retriever
    if _retriever is None:
        _retriever = ApexisRetriever()
    return _retriever