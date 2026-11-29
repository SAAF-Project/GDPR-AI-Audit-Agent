"""In-process Streamlit smoke check with repository synthetic data; no browser or provider."""
from pathlib import Path

from streamlit.testing.v1 import AppTest

app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=20).run()
assert not app.exception, app.exception
assert any("human review required" in element.value for element in app.caption)
assert len(app.metric) == 4, "Synthetic sample must complete the masking pipeline"
assert app.metric[0].value == "2", "Both synthetic records must be processed"
print("Streamlit synthetic sample rendered without exceptions; no authentication or deployment tested")
