"""An interrupted fine-tuning must resume and give the same model as an uninterrupted one."""
import numpy as np
import pytest


def test_interrupted_training_resumes_identically(tmp_path, settings):
    tok_dir = settings.models_dir / "pretrained/SecureBERT"
    if not (tok_dir / "tokenizer.json").exists():
        pytest.skip("SecureBERT tokenizer not available")
    pytest.importorskip("transformers")
    from transformers import AutoTokenizer, RobertaConfig, RobertaForSequenceClassification

    from cti_ai.classification.transformer import TransformerClassifier, TransformerConfig

    tiny = tmp_path / "tiny"
    tok = AutoTokenizer.from_pretrained(tok_dir)
    RobertaForSequenceClassification(RobertaConfig(
        vocab_size=len(tok), hidden_size=32, num_hidden_layers=1, num_attention_heads=2, intermediate_size=64,
        max_position_embeddings=514, type_vocab_size=1, pad_token_id=tok.pad_token_id, num_labels=4)).save_pretrained(tiny)
    tok.save_pretrained(tiny)
    texts = ["The malware encrypts files.", "The APT stole documents.", "A banking trojan.", "The wiper ran."] * 6
    y = np.array([0, 1, 2, 3] * 6)
    cfg = dict(base_model_dir=str(tiny), epochs=3, batch_size=8, threads=1, max_len=32, patience=9, lr=1e-3)

    def make():
        import torch

        torch.manual_seed(0)
        return TransformerClassifier("tiny", TransformerConfig(**cfg))

    ref = make()
    init = {k: v.clone() for k, v in ref.model.state_dict().items()}
    ref.fit(texts, y, texts[:8], y[:8], log=lambda *_: None)

    class Killed(Exception):
        pass

    def kill_in_epoch_3(msg):
        if "epoch 3 step 0" in msg:
            raise Killed

    ckpt = tmp_path / "run.checkpoint.pt"
    first = make()
    first.model.load_state_dict(init)
    with pytest.raises(Killed):
        first.fit(texts, y, texts[:8], y[:8], log=kill_in_epoch_3, checkpoint_path=ckpt)
    assert ckpt.exists()

    logs = []
    second = make()
    second.fit(texts, y, texts[:8], y[:8], log=logs.append, checkpoint_path=ckpt)
    assert any("resumed after epoch 2" in m for m in logs)
    assert [e["epoch"] for e in second.history.epochs] == [1, 2, 3]
    assert np.allclose(ref.predict_proba(texts[:4]), second.predict_proba(texts[:4]), atol=1e-5)

    other = TransformerClassifier("tiny", TransformerConfig(**{**cfg, "lr": 5e-4}))
    with pytest.raises(ValueError, match="another configuration"):
        other.fit(texts, y, texts[:8], y[:8], log=lambda *_: None, checkpoint_path=ckpt)
