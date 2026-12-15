"""Export the P1 JSON Schemas (output + request) from the Pydantic contracts."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cti_ai.schemas import AnalysisResult, AnalyzeRequest  # noqa: E402

out = ROOT / "cti_ai" / "schemas"
out.mkdir(exist_ok=True)
(out / "analysis_result.schema.json").write_text(json.dumps(AnalysisResult.model_json_schema(), indent=2), "utf-8")
(out / "analyze_request.schema.json").write_text(json.dumps(AnalyzeRequest.model_json_schema(), indent=2), "utf-8")
print("written to", out)
