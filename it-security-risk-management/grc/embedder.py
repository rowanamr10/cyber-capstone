"""Step 3.2 - turns a sentence into 384 numbers that describe its meaning (sentence embedding).

Model: all-MiniLM-L6-v2 (English). It runs on this computer, so no regulation or company text leaves it.
The first use downloads the model (about 80 MB) into out/models/ and checks its SHA-256.
"""
import hashlib
import io
import tarfile
import urllib.request

import numpy as np

from grc.registry import ROOT

URL = "https://chroma-onnx-models.s3.amazonaws.com/all-MiniLM-L6-v2/onnx.tar.gz"
SHA256 = "913d7300ceae3b2dbc2c50d1de4baacab4be7b9380491c27fab7418616a16ec3"
FOLDER = ROOT / "out" / "models" / "all-MiniLM-L6-v2"
FILES = ("model.onnx", "tokenizer.json")


def _download():
    print("Downloading the language model (about 80 MB, first time only)...", flush=True)
    with urllib.request.urlopen(URL, timeout=60) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise OSError("the downloaded model does not match its expected SHA-256")
    FOLDER.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for name in FILES:
            part = FOLDER / (name + ".part")
            part.write_bytes(archive.extractfile("onnx/" + name).read())
            part.replace(FOLDER / name)


class Embedder:
    def __init__(self):
        import onnxruntime
        from tokenizers import Tokenizer

        if not all((FOLDER / name).exists() for name in FILES):
            _download()
        self.tokenizer = Tokenizer.from_file(str(FOLDER / "tokenizer.json"))
        self.tokenizer.enable_truncation(256)
        self.tokenizer.enable_padding()
        self.session = onnxruntime.InferenceSession(str(FOLDER / "model.onnx"), providers=["CPUExecutionProvider"])

    def __call__(self, texts):
        """One row per text. Rows have length 1, so a dot product is the cosine similarity."""
        rows = []
        for i in range(0, len(texts), 32):
            batch = self.tokenizer.encode_batch(list(texts[i:i + 32]))
            ids = np.array([e.ids for e in batch], dtype=np.int64)
            mask = np.array([e.attention_mask for e in batch], dtype=np.int64)
            tokens = self.session.run(None, {"input_ids": ids, "attention_mask": mask,
                                             "token_type_ids": np.zeros_like(ids)})[0]
            weights = mask[..., None]
            mean = (tokens * weights).sum(axis=1) / weights.sum(axis=1)
            rows.append(mean / np.linalg.norm(mean, axis=1, keepdims=True))
        return np.vstack(rows)
