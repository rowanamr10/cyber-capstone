"""Step 3.2 - hybrid search over the knowledge base: the "retrieval" part of RAG.

keyword search (BM25)  finds the exact words
vector search          finds the same meaning in other words
Both rankings are merged with Reciprocal Rank Fusion: score = sum of 1 / (60 + rank).

A search result is only a CANDIDATE. Similar text does not prove that two requirements are equivalent.
"""
import math
import re
from collections import Counter

import numpy as np

from grc.knowledge import all_requirements

STOP = set("a about all an and any are as at be been but by can could did do does everything for from had has have he "
           "her him his how i if in into is it its me my of on one or our out shall she should so some such than that the "
           "their them then there they this to up us was we were what when where which who why will with would you "
           "your".split())
MIN_COSINE = 0.25  # below this a vector match is noise


def words(text):
    found = re.findall(r"[a-z0-9]+", text.lower())
    return [w[:-1] if len(w) > 3 and w.endswith("s") and not w.endswith("ss") else w for w in found if w not in STOP]


class SearchIndex:
    def __init__(self, frameworks, embed=None):
        """embed: function texts -> vectors. Without it only the keyword search runs."""
        self.embed = embed
        self.requirements, self.counts, self.vectors = [], [], None
        self._add(all_requirements(frameworks))

    def add(self, framework):
        """Make one more framework searchable without rebuilding the others."""
        self._add(framework["requirements"])

    def _add(self, requirements):
        texts = [f"{r['title']}. {r.get('focus', r['text'])}" for r in requirements]
        self.requirements += requirements
        self.counts += [Counter(words(t)) for t in texts]
        self.lengths = [sum(c.values()) for c in self.counts]
        self.document_frequency = Counter(w for c in self.counts for w in c)
        if self.embed and texts:
            new = self.embed(texts)
            self.vectors = new if self.vectors is None else np.vstack([self.vectors, new])

    def _bm25(self, query, i, k1=1.5, b=0.75):
        average = sum(self.lengths) / len(self.lengths)
        score = 0.0
        for w in set(words(query)):
            tf, df = self.counts[i][w], self.document_frequency[w]
            if tf:
                idf = math.log(1 + (len(self.counts) - df + 0.5) / (df + 0.5))
                score += idf * tf * (k1 + 1) / (tf + k1 * (1 - b + b * self.lengths[i] / average))
        return score

    def search(self, query, framework_id=None, top=5):
        chosen = [i for i, r in enumerate(self.requirements) if framework_id in (None, r["framework_id"])]
        keyword = {i: self._bm25(query, i) for i in chosen}
        meaning = {}
        if self.embed:
            similarity = self.vectors @ self.embed([query])[0]
            meaning = {i: float(similarity[i]) for i in chosen}
        rankings = {
            "keyword": sorted((i for i in chosen if keyword[i] > 0), key=lambda i: -keyword[i]),
            "meaning": sorted((i for i in meaning if meaning[i] >= MIN_COSINE), key=lambda i: -meaning[i]),
        }
        score, found_by = Counter(), {}
        for name, ranking in rankings.items():
            for rank, i in enumerate(ranking[:50], start=1):
                score[i] += 1 / (60 + rank)
                found_by.setdefault(i, []).append(name)
        return [{**self.requirements[i], "score": round(s, 4), "found_by": found_by[i]}
                for i, s in score.most_common(top)]


def build_index(frameworks):
    """The real index. If the language model cannot be loaded, keyword search still works."""
    try:
        from grc.embedder import Embedder
        return SearchIndex(frameworks, Embedder())
    except (ImportError, OSError) as error:
        print(f"Warning: keyword search only, the language model is not available ({error})")
        return SearchIndex(frameworks)
