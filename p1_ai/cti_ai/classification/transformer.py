"""Fine-tuning of SecureBERT (cybersecurity RoBERTa) for 4-class classification.

Model: ehsanaghaei/SecureBERT (RoBERTa-base, 125M parameters,
license bigscience-openrail-m — research use permitted, use restrictions
apply; see the model card). Pinned revision stored in
models/pretrained/SecureBERT/REVISION.

CPU-oriented optimisations: dynamic padding with length-bucketed batches
(median document ≈ 105 tokens, so padding to 256 would waste ~60% compute),
max_length=256 (covers 99% of training documents), long reports handled at
inference by LongDocumentAdapter (sentence-aligned windows, mean probability).
"""
from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

import numpy as np
import torch
import torch.nn.functional as F
from sklearn.metrics import f1_score

from ..labels import CATEGORIES, ID2LABEL, LABEL2ID
from ..preprocessing.text_cleaning import clean_for_classification
from ..security import record_model_hash, verify_model_file
from .dl_models import resolve_model_dir


@dataclass
class TransformerConfig:
    base_model_dir: str
    max_len: int = 256
    batch_size: int = 16
    lr: float = 2e-5
    weight_decay: float = 0.01
    epochs: int = 4
    warmup_ratio: float = 0.1
    seed: int = 13
    threads: int = 10
    patience: int = 2


@dataclass
class TransformerHistory:
    epochs: list[dict] = field(default_factory=list)
    best_epoch: int = -1
    best_val_macro_f1: float = -1.0
    train_time_s: float = 0.0
    temperature: float = 1.0


def _prep(t: str) -> str:
    return clean_for_classification(t, lowercase=False)


class TransformerClassifier:
    def __init__(self, name: str, cfg: TransformerConfig, model_dir: str | None = None) -> None:
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self.name = name
        self.cfg = cfg
        src = model_dir or str(resolve_model_dir(cfg.base_model_dir))
        self.tokenizer = AutoTokenizer.from_pretrained(src)
        self.model = AutoModelForSequenceClassification.from_pretrained(
            src, num_labels=len(CATEGORIES), id2label=ID2LABEL, label2id=LABEL2ID)
        self.temperature = 1.0
        self.history = TransformerHistory()

    def _batches(self, texts: list[str], bs: int, shuffle: bool, rng: np.random.Generator | None = None):
        enc = [self.tokenizer(_prep(t), truncation=True, max_length=self.cfg.max_len)["input_ids"] for t in texts]
        order = np.argsort([len(e) for e in enc])
        batches = [order[i:i + bs] for i in range(0, len(order), bs)]
        if shuffle and rng is not None:
            rng.shuffle(batches)
        pad = self.tokenizer.pad_token_id
        for b in batches:
            L = max(len(enc[i]) for i in b)
            ids = torch.full((len(b), L), pad, dtype=torch.long)
            att = torch.zeros((len(b), L), dtype=torch.long)
            for r, i in enumerate(b):
                ids[r, :len(enc[i])] = torch.tensor(enc[i])
                att[r, :len(enc[i])] = 1
            yield b, ids, att

    @torch.no_grad()
    def _logits(self, texts: list[str], bs: int = 32) -> np.ndarray:
        self.model.eval()
        out = np.zeros((len(texts), len(CATEGORIES)), dtype=np.float32)
        for b, ids, att in self._batches(texts, bs, shuffle=False):
            out[b] = self.model(input_ids=ids, attention_mask=att).logits.float().numpy()
        return out

    def fit(self, train_texts, y_train, val_texts, y_val, log=print,
            checkpoint_path: Path | None = None) -> TransformerHistory:
        """Fine-tune. With ``checkpoint_path`` the full training state is written
        after every epoch and an interrupted run resumes from the last one."""
        from transformers import get_linear_schedule_with_warmup

        cfg = self.cfg
        torch.manual_seed(cfg.seed)
        torch.set_num_threads(cfg.threads)
        rng = np.random.default_rng(cfg.seed)
        y_t = torch.as_tensor(np.asarray(y_train), dtype=torch.long)
        counts = np.bincount(y_train, minlength=len(CATEGORIES))
        weights = torch.tensor(len(y_train) / (len(CATEGORIES) * np.maximum(counts, 1)), dtype=torch.float)
        opt = torch.optim.AdamW(self.model.parameters(), lr=cfg.lr, weight_decay=cfg.weight_decay)
        steps = cfg.epochs * int(np.ceil(len(train_texts) / cfg.batch_size))
        sched = get_linear_schedule_with_warmup(opt, int(cfg.warmup_ratio * steps), steps)
        best_state, bad, start_epoch, elapsed_before = None, 0, 1, 0.0
        signature = json.dumps({"cfg": asdict(cfg), "n_train": len(train_texts), "n_val": len(val_texts)}, sort_keys=True)
        if checkpoint_path is not None and Path(checkpoint_path).exists():
            ck = torch.load(checkpoint_path, map_location="cpu", weights_only=True)
            if ck["signature"] != signature:
                raise ValueError(f"{checkpoint_path} belongs to another configuration: delete it to start again")
            self.model.load_state_dict(ck["model"])
            opt.load_state_dict(ck["optimizer"])
            sched.load_state_dict(ck["scheduler"])
            best_state, bad = ck["best_state"], ck["bad"]
            self.history = TransformerHistory(**ck["history"])
            rng.bit_generator.state = json.loads(ck["numpy_rng"])
            torch.set_rng_state(ck["torch_rng"])
            start_epoch, elapsed_before = ck["epoch"] + 1, ck["elapsed_s"]
            log(f"[{self.name}] resumed after epoch {ck['epoch']} "
                f"(best val_macroF1={self.history.best_val_macro_f1:.4f})")
        t0 = time.perf_counter() - elapsed_before
        for epoch in range(start_epoch, cfg.epochs + 1):
            if bad >= cfg.patience:
                break
            self.model.train()
            tot, n, correct = 0.0, 0, 0
            for k, (b, ids, att) in enumerate(self._batches(train_texts, cfg.batch_size, True, rng)):
                logits = self.model(input_ids=ids, attention_mask=att).logits
                loss = F.cross_entropy(logits, y_t[b], weight=weights)
                opt.zero_grad()
                loss.backward()
                torch.nn.utils.clip_grad_norm_(self.model.parameters(), 1.0)
                opt.step()
                sched.step()
                tot += loss.item() * len(b)
                correct += (logits.argmax(1) == y_t[b]).sum().item()
                n += len(b)
                if k % 20 == 0:
                    log(f"[{self.name}] epoch {epoch} step {k} loss={loss.item():.4f} elapsed={time.perf_counter() - t0:.0f}s")
            vl = self._logits(val_texts)
            vloss = F.cross_entropy(torch.tensor(vl), torch.as_tensor(np.asarray(y_val)), weight=weights).item()
            vpred = vl.argmax(1)
            vf1 = f1_score(y_val, vpred, average="macro")
            rec = {"epoch": epoch, "train_loss": tot / n, "train_accuracy": correct / n, "val_loss": vloss,
                   "val_accuracy": float((vpred == np.asarray(y_val)).mean()), "val_macro_f1": float(vf1),
                   "elapsed_s": time.perf_counter() - t0}
            self.history.epochs.append(rec)
            log(f"[{self.name}] epoch {epoch} done train_loss={rec['train_loss']:.4f} val_loss={vloss:.4f} val_macroF1={vf1:.4f}")
            if vf1 > self.history.best_val_macro_f1 + 1e-4:
                self.history.best_val_macro_f1, self.history.best_epoch = float(vf1), epoch
                best_state = {k: v.detach().clone() for k, v in self.model.state_dict().items()}
                bad = 0
            else:
                bad += 1
            if checkpoint_path is not None:
                ckpt = Path(checkpoint_path)
                ckpt.parent.mkdir(parents=True, exist_ok=True)
                tmp = ckpt.with_suffix(".tmp")
                torch.save({"signature": signature, "epoch": epoch, "model": self.model.state_dict(),
                            "optimizer": opt.state_dict(), "scheduler": sched.state_dict(),
                            "best_state": best_state, "bad": bad, "history": asdict(self.history),
                            "numpy_rng": json.dumps(rng.bit_generator.state), "torch_rng": torch.get_rng_state(),
                            "elapsed_s": time.perf_counter() - t0}, tmp)
                tmp.replace(ckpt)  # atomic: a crash while writing keeps the previous checkpoint
                log(f"[{self.name}] checkpoint written after epoch {epoch}")
        self.model.load_state_dict(best_state)
        self.history.train_time_s = time.perf_counter() - t0
        from .ml_models import fit_temperature

        self.temperature = fit_temperature(self._logits(val_texts), np.asarray(y_val))
        self.history.temperature = self.temperature
        return self.history

    def predict_proba(self, texts: list[str]) -> np.ndarray:
        z = self._logits(list(texts)) / self.temperature
        z = z - z.max(axis=1, keepdims=True)
        e = np.exp(z)
        return e / e.sum(axis=1, keepdims=True)

    def save(self, directory: Path) -> Path:
        out = directory / self.name
        out.mkdir(parents=True, exist_ok=True)
        self.model.save_pretrained(out, safe_serialization=True)
        self.tokenizer.save_pretrained(out)
        digest = record_model_hash(out / "model.safetensors")
        (out / "p1_meta.json").write_text(json.dumps({
            "model_name": self.name, "family": "transformer", "config": asdict(self.cfg),
            "history": asdict(self.history), "temperature": self.temperature, "categories": list(CATEGORIES),
            "weights_sha256": digest, "base_model": "ehsanaghaei/SecureBERT",
            "base_revision": (resolve_model_dir(self.cfg.base_model_dir) / "REVISION").read_text().strip()
            if (resolve_model_dir(self.cfg.base_model_dir) / "REVISION").exists() else None,
            "n_parameters": sum(p.numel() for p in self.model.parameters()), "torch_version": torch.__version__,
        }, indent=2), "utf-8")
        return out

    @classmethod
    def load(cls, directory: Path, name: str) -> "TransformerClassifier":
        d = directory / name
        verify_model_file(d / "model.safetensors")
        meta = json.loads((d / "p1_meta.json").read_text("utf-8"))
        obj = cls(name, TransformerConfig(**meta["config"]), model_dir=str(d))
        obj.temperature = float(meta["temperature"])
        obj.history = TransformerHistory(**meta["history"])
        return obj
