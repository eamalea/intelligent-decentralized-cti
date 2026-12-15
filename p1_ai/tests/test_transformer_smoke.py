"""Smoke test of the transformer fine-tuning pipeline.

Uses the real SecureBERT tokenizer but a *tiny randomly initialised* RoBERTa
(1 layer) so that the training loop, temperature scaling, serialisation,
integrity check and reloading are exercised without the 500 MB weights.
It verifies the code path only — not model quality.
"""
import numpy as np
import pytest


def test_transformer_pipeline_tiny_model(tmp_path, monkeypatch, settings):
    tok_dir = settings.models_dir / "pretrained/SecureBERT"
    if not (tok_dir / "tokenizer.json").exists():
        pytest.skip("SecureBERT tokenizer not available")
    pytest.importorskip("transformers")
    from transformers import AutoTokenizer, RobertaConfig, RobertaForSequenceClassification

    tiny = tmp_path / "tiny_roberta"
    tok = AutoTokenizer.from_pretrained(tok_dir)
    cfg = RobertaConfig(vocab_size=len(tok), hidden_size=32, num_hidden_layers=1, num_attention_heads=2,
                        intermediate_size=64, max_position_embeddings=514, type_vocab_size=1,
                        pad_token_id=tok.pad_token_id, num_labels=4)
    RobertaForSequenceClassification(cfg).save_pretrained(tiny)
    tok.save_pretrained(tiny)

    monkeypatch.setenv("CTI_AI_MODELS_DIR", str(tmp_path / "models"))
    from cti_ai.classification.transformer import TransformerClassifier, TransformerConfig

    texts = ["The malware encrypts files and demands a ransom.", "The APT exfiltrated government documents.",
             "A banking trojan stole credentials.", "The wiper destroyed the master boot record."] * 6
    y = np.array([0, 1, 2, 3] * 6)
    clf = TransformerClassifier("tiny", TransformerConfig(base_model_dir=str(tiny), epochs=1, batch_size=8,
                                                          threads=2, max_len=32))
    hist = clf.fit(texts, y, texts[:8], y[:8], log=lambda *_: None)
    assert hist.epochs and hist.temperature > 0
    p = clf.predict_proba(texts[:3])
    assert p.shape == (3, 4) and np.allclose(p.sum(1), 1, atol=1e-5)
    clf.save(tmp_path / "models" / "transformer")
    again = TransformerClassifier.load(tmp_path / "models" / "transformer", "tiny")
    assert np.allclose(again.predict_proba(texts[:3]), p, atol=1e-5)
