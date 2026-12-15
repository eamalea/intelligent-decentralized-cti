"""Deep-learning text classifiers (PyTorch): BiLSTM + attention and TextCNN.

Both use the SecureBERT byte-level BPE tokenizer (robust to tool names, file
paths and other out-of-vocabulary CTI tokens). Embeddings are either learned
from scratch or initialised from SecureBERT's pre-trained input embeddings
(``embedding_init="securebert"``) — a cheap way to inject domain-specific
pre-trained knowledge into lightweight models.

Training protocol (identical for every DL model):
* training split only; class-weighted cross-entropy (imbalance);
* AdamW, gradient clipping, early stopping on *validation* macro-F1;
* temperature scaling fitted on validation logits after early stopping;
* every epoch's loss / accuracy / macro-F1 is logged (training curves).
"""
from __future__ import annotations

import json
import math
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from sklearn.metrics import f1_score

from ..labels import CATEGORIES
from ..preprocessing.text_cleaning import clean_for_classification
from ..security import record_model_hash, verify_model_file


@dataclass
class DLConfig:
    arch: str = "bilstm_attention"  # or "textcnn"
    embedding_init: str = "random"  # or "securebert"
    embedding_dim: int = 200
    hidden_dim: int = 128  # BiLSTM hidden size per direction
    num_filters: int = 128  # TextCNN filters per kernel size
    kernel_sizes: tuple = (2, 3, 4, 5)
    dropout: float = 0.5
    max_len: int = 256
    batch_size: int = 32
    lr: float = 1e-3
    embedding_lr: float = 1e-4  # smaller LR for pre-trained embeddings
    weight_decay: float = 1e-4
    max_epochs: int = 30
    patience: int = 5
    seed: int = 13
    tokenizer_dir: str = ""
    vocab_size: int = 0
    pad_id: int = 1


# ---------------------------------------------------------------------- models
class BiLSTMAttention(nn.Module):
    def __init__(self, cfg: DLConfig, n_classes: int) -> None:
        super().__init__()
        self.emb = nn.Embedding(cfg.vocab_size, cfg.embedding_dim, padding_idx=cfg.pad_id)
        self.emb_drop = nn.Dropout(0.25)
        self.lstm = nn.LSTM(cfg.embedding_dim, cfg.hidden_dim, batch_first=True, bidirectional=True)
        self.att = nn.Linear(2 * cfg.hidden_dim, 1)  # additive (Bahdanau-style) attention scorer
        self.drop = nn.Dropout(cfg.dropout)
        self.out = nn.Linear(2 * cfg.hidden_dim, n_classes)

    def forward(self, ids: torch.Tensor, mask: torch.Tensor, return_attention: bool = False):
        x = self.emb_drop(self.emb(ids))
        lengths = mask.sum(1).clamp(min=1).cpu()
        packed = nn.utils.rnn.pack_padded_sequence(x, lengths, batch_first=True, enforce_sorted=False)
        h, _ = self.lstm(packed)
        h, _ = nn.utils.rnn.pad_packed_sequence(h, batch_first=True, total_length=ids.size(1))
        scores = self.att(torch.tanh(h)).squeeze(-1).masked_fill(~mask, -1e9)
        alpha = torch.softmax(scores, dim=1)
        ctx = (alpha.unsqueeze(-1) * h).sum(1)
        logits = self.out(self.drop(ctx))
        return (logits, alpha) if return_attention else logits


class TextCNN(nn.Module):
    def __init__(self, cfg: DLConfig, n_classes: int) -> None:
        super().__init__()
        self.emb = nn.Embedding(cfg.vocab_size, cfg.embedding_dim, padding_idx=cfg.pad_id)
        self.emb_drop = nn.Dropout(0.25)
        self.convs = nn.ModuleList([nn.Conv1d(cfg.embedding_dim, cfg.num_filters, k) for k in cfg.kernel_sizes])
        self.drop = nn.Dropout(cfg.dropout)
        self.out = nn.Linear(cfg.num_filters * len(cfg.kernel_sizes), n_classes)

    def forward(self, ids: torch.Tensor, mask: torch.Tensor, return_attention: bool = False):
        x = self.emb_drop(self.emb(ids)).transpose(1, 2)  # (B, E, T)
        feats = []
        for conv in self.convs:
            c = F.relu(conv(x))
            m = mask[:, : c.size(2)].unsqueeze(1)
            c = c.masked_fill(~m, -1e4)
            feats.append(c.max(dim=2).values)  # max-over-time pooling
        logits = self.out(self.drop(torch.cat(feats, dim=1)))
        return (logits, None) if return_attention else logits


ARCHS = {"bilstm_attention": BiLSTMAttention, "textcnn": TextCNN}


# ------------------------------------------------------------------ utilities
def resolve_model_dir(d: str) -> Path:
    """Directories are stored relative to models/ so that artefacts are portable."""
    from ..config import get_settings

    return Path(d) if Path(d).is_absolute() else get_settings().models_dir / d


def _tokenizer(tokenizer_dir: str):
    from transformers import AutoTokenizer

    return AutoTokenizer.from_pretrained(resolve_model_dir(tokenizer_dir))


def encode(tokenizer, texts: list[str], max_len: int) -> tuple[torch.Tensor, torch.Tensor]:
    enc = tokenizer([clean_for_classification(t) for t in texts], truncation=True, max_length=max_len,
                    padding="max_length", return_tensors="pt")
    return enc["input_ids"], enc["attention_mask"].bool()


def securebert_embeddings(model_dir: str) -> torch.Tensor:
    """Load only the input-embedding matrix of SecureBERT (no full model needed)."""
    path = Path(model_dir)
    st = path / "model.safetensors"
    if st.exists():
        from safetensors.torch import load_file

        sd = load_file(str(st))
    else:
        sd = torch.load(path / "pytorch_model.bin", map_location="cpu", weights_only=True)
    for k in ("roberta.embeddings.word_embeddings.weight", "embeddings.word_embeddings.weight"):
        if k in sd:
            return sd[k].clone()
    raise KeyError("word embedding matrix not found in SecureBERT checkpoint")


def _set_seed(seed: int) -> None:
    import random

    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)


@dataclass
class TrainHistory:
    epochs: list[dict] = field(default_factory=list)
    best_epoch: int = -1
    best_val_macro_f1: float = -1.0
    train_time_s: float = 0.0
    temperature: float = 1.0


class TorchTextClassifier:
    """Trainable / serialisable wrapper exposing ``predict_proba``."""

    def __init__(self, name: str, cfg: DLConfig) -> None:
        self.name = name
        self.cfg = cfg
        self.tokenizer = _tokenizer(cfg.tokenizer_dir)
        cfg.vocab_size = len(self.tokenizer)
        cfg.pad_id = self.tokenizer.pad_token_id
        if cfg.embedding_init == "securebert":
            cfg.embedding_dim = 768
        self.model = ARCHS[cfg.arch](cfg, len(CATEGORIES))
        self.temperature = 1.0
        self.history = TrainHistory()

    # ------------------------------------------------------------------ train
    def fit(self, train_texts, y_train, val_texts, y_val, log=print) -> TrainHistory:
        cfg = self.cfg
        _set_seed(cfg.seed)
        self.model = ARCHS[cfg.arch](cfg, len(CATEGORIES))
        if cfg.embedding_init == "securebert":
            self.model.emb.weight.data.copy_(securebert_embeddings(str(resolve_model_dir(cfg.tokenizer_dir))))
        Xtr, Mtr = encode(self.tokenizer, train_texts, cfg.max_len)
        Xva, Mva = encode(self.tokenizer, val_texts, cfg.max_len)
        ytr = torch.as_tensor(y_train, dtype=torch.long)
        counts = np.bincount(y_train, minlength=len(CATEGORIES))
        weights = torch.tensor(len(y_train) / (len(CATEGORIES) * np.maximum(counts, 1)), dtype=torch.float)
        emb_params = list(self.model.emb.parameters())
        other = [p for n, p in self.model.named_parameters() if not n.startswith("emb.")]
        opt = torch.optim.AdamW([
            {"params": emb_params, "lr": cfg.embedding_lr if cfg.embedding_init == "securebert" else cfg.lr},
            {"params": other, "lr": cfg.lr}], weight_decay=cfg.weight_decay)
        best_state, bad = None, 0
        t0 = time.perf_counter()
        g = torch.Generator().manual_seed(cfg.seed)
        for epoch in range(1, cfg.max_epochs + 1):
            self.model.train()
            perm = torch.randperm(len(ytr), generator=g)
            tot, correct, n = 0.0, 0, 0
            for i in range(0, len(perm), cfg.batch_size):
                idx = perm[i:i + cfg.batch_size]
                logits = self.model(Xtr[idx], Mtr[idx])
                loss = F.cross_entropy(logits, ytr[idx], weight=weights)
                opt.zero_grad()
                loss.backward()
                nn.utils.clip_grad_norm_(self.model.parameters(), 1.0)
                opt.step()
                tot += loss.item() * len(idx)
                correct += (logits.argmax(1) == ytr[idx]).sum().item()
                n += len(idx)
            val_logits = self._logits(Xva, Mva)
            val_loss = F.cross_entropy(val_logits, torch.as_tensor(y_val), weight=weights).item()
            val_pred = val_logits.argmax(1).numpy()
            vf1 = f1_score(y_val, val_pred, average="macro")
            rec = {"epoch": epoch, "train_loss": tot / n, "train_accuracy": correct / n, "val_loss": val_loss,
                   "val_accuracy": float((val_pred == y_val).mean()), "val_macro_f1": float(vf1),
                   "elapsed_s": time.perf_counter() - t0}
            self.history.epochs.append(rec)
            log(f"[{self.name}] epoch {epoch} loss={rec['train_loss']:.4f} val_loss={val_loss:.4f} "
                f"val_macroF1={vf1:.4f}")
            if vf1 > self.history.best_val_macro_f1 + 1e-4:
                self.history.best_val_macro_f1, self.history.best_epoch = float(vf1), epoch
                best_state = {k: v.detach().clone() for k, v in self.model.state_dict().items()}
                bad = 0
            else:
                bad += 1
                if bad >= cfg.patience:
                    break
        self.model.load_state_dict(best_state)
        self.history.train_time_s = time.perf_counter() - t0
        # temperature scaling on validation logits
        from .ml_models import fit_temperature

        self.temperature = fit_temperature(self._logits(Xva, Mva).numpy(), np.asarray(y_val))
        self.history.temperature = self.temperature
        return self.history

    # -------------------------------------------------------------- inference
    @torch.no_grad()
    def _logits(self, X: torch.Tensor, M: torch.Tensor, bs: int = 128) -> torch.Tensor:
        self.model.eval()
        return torch.cat([self.model(X[i:i + bs], M[i:i + bs]) for i in range(0, len(X), bs)])

    def predict_proba(self, texts: list[str]) -> np.ndarray:
        X, M = encode(self.tokenizer, list(texts), self.cfg.max_len)
        return torch.softmax(self._logits(X, M) / self.temperature, dim=1).numpy()

    @torch.no_grad()
    def attention(self, text: str) -> list[tuple[str, float]]:
        """Token-level attention weights (BiLSTM only) for explanation."""
        if self.cfg.arch != "bilstm_attention":
            return []
        X, M = encode(self.tokenizer, [text], self.cfg.max_len)
        self.model.eval()
        _, alpha = self.model(X, M, return_attention=True)
        n = int(M.sum())
        toks = self.tokenizer.convert_ids_to_tokens(X[0, :n].tolist())
        return [(t.replace("Ġ", " ").strip(), float(a)) for t, a in zip(toks, alpha[0, :n].tolist())]

    # ------------------------------------------------------------ persistence
    def save(self, directory: Path) -> Path:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{self.name}.pt"
        torch.save({"state_dict": self.model.state_dict(), "temperature": self.temperature}, path)
        digest = record_model_hash(path)
        cfg = asdict(self.cfg)
        cfg["kernel_sizes"] = list(cfg["kernel_sizes"])
        (directory / f"{self.name}.meta.json").write_text(json.dumps({
            "model_name": self.name, "family": "deep_learning", "config": cfg, "categories": list(CATEGORIES),
            "history": asdict(self.history), "artefact": path.name, "sha256": digest,
            "n_parameters": sum(p.numel() for p in self.model.parameters()),
            "torch_version": torch.__version__,
        }, indent=2), "utf-8")
        return path

    @classmethod
    def load(cls, directory: Path, name: str) -> "TorchTextClassifier":
        meta = json.loads((directory / f"{name}.meta.json").read_text("utf-8"))
        cfgd = meta["config"]
        cfgd["kernel_sizes"] = tuple(cfgd["kernel_sizes"])
        cfg = DLConfig(**cfgd)
        obj = cls(name, cfg)
        obj.cfg = cfg  # keep saved vocab/embedding dims
        obj.model = ARCHS[cfg.arch](cfg, len(CATEGORIES))
        path = directory / f"{name}.pt"
        verify_model_file(path)
        ckpt = torch.load(path, map_location="cpu", weights_only=True)
        obj.model.load_state_dict(ckpt["state_dict"])
        obj.temperature = float(ckpt["temperature"])
        obj.history = TrainHistory(**meta["history"])
        return obj


def n_params(model: nn.Module) -> int:
    return sum(p.numel() for p in model.parameters())


__all__ = ["DLConfig", "TorchTextClassifier", "BiLSTMAttention", "TextCNN", "math"]
