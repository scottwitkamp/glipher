"""Cross-implementation parity tests: Python (`awp1.core`) vs JS (`site/index.html`)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from awp1 import VerifyError, unproject_lines, verify

REPO_ROOT = Path(__file__).resolve().parents[1]
VECTORS_PATH = REPO_ROOT / "tests" / "vectors.json"
SITE_HTML_PATH = REPO_ROOT / "site" / "index.html"


def _extract_site_script() -> str:
    html = SITE_HTML_PATH.read_text(encoding="utf-8")
    matches = re.findall(r"<script>([\s\S]*?)</script>", html)
    if not matches:
        raise AssertionError("No <script> block found in site/index.html")
    return matches[-1]


def _run_py_case(raw: str, policy: dict) -> dict:
    try:
        res = verify(raw, policy)
        reconstructed = unproject_lines(res.projection_lines)
        return {
            "ok": True,
            "source_format": res.source_format,
            "max_tier": res.max_tier,
            "requires_hat": res.requires_hat,
            "badge": res.badge,
            "projection_lines": res.projection_lines,
            "canonical_wire": res.canonical_wire,
            "roundtrip_ok": reconstructed == res.canonical_wire,
        }
    except VerifyError as ve:
        return {
            "ok": False,
            "line": ve.line,
            "code": ve.code,
            "detail": ve.detail,
            "compact": ve.compact(),
        }


def _run_js_batch(cases: list[dict]) -> tuple[list[dict], dict]:
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("Node.js is not available on PATH")

    script_src = _extract_site_script()
    harness = r"""
const fs = require("fs");
const vm = require("vm");
const payload = JSON.parse(fs.readFileSync(0, "utf8"));
const sandbox = { TextEncoder, performance: { now: () => 0 } };
sandbox.globalThis = sandbox;
vm.runInNewContext(payload.script, sandbox);
const api = sandbox.__AWP1__;
if (!api) throw new Error("__AWP1__ not exported by site/index.html");

function evalOne(raw, policy) {
  try {
    const res = api.verify(raw, policy);
    const reconstructed = api.unprojectLines(res.projection_lines);
    return {
      ok: true,
      source_format: res.source_format,
      max_tier: res.max_tier,
      requires_hat: res.requires_hat,
      badge: res.badge,
      projection_lines: res.projection_lines,
      canonical_wire: res.canonical_wire,
      roundtrip_ok: reconstructed === res.canonical_wire,
    };
  } catch (err) {
    if (err instanceof api.VerifyError) {
      return {
        ok: false,
        line: err.line,
        code: err.code,
        detail: err.detail,
        compact: err.compact(),
      };
    }
    throw err;
  }
}

const results = payload.cases.map(c => evalOne(c.input, c.policy));
const presetResults = {};
for (const [name, p] of Object.entries(api.PRESETS)) {
  presetResults[name] = {
    input: p.frame,
    policy: JSON.parse(p.policy),
    js: evalOne(p.frame, JSON.parse(p.policy)),
  };
}
process.stdout.write(JSON.stringify({ results, presets: presetResults }));
"""
    proc = subprocess.run(
        [node, "-e", harness],
        input=json.dumps({"script": script_src, "cases": cases}),
        text=True,
        encoding="utf-8",
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"Node JS harness failed (rc={proc.returncode}):\n{proc.stderr}")
    out = json.loads(proc.stdout)
    return out["results"], out["presets"]


class TestPythonJsParity(unittest.TestCase):
    def test_shared_vectors_and_site_presets_parity(self) -> None:
        data = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
        policies = data["policies"]
        vectors = list(data["vectors"])

        # Add dynamic envelope boundary vectors (>4096 bytes, >32 lines, 32 JSON steps)
        vectors.extend([
            {
                "id": "dyn_e00_bytes_over_4096",
                "policy": "empty",
                "input": "NEED NONE\n" + "\n".join(f'SET A "{"x" * 120}"' for _ in range(36)) + "\nRET NONE",
                "expect_ok": False,
                "expect_code": "E00_ENVELOPE",
                "expect_line": 0,
            },
            {
                "id": "dyn_e00_lines_over_32",
                "policy": "empty",
                "input": "NEED NONE\n" + "\n".join("SET A 1" for _ in range(32)),
                "expect_ok": False,
                "expect_code": "E00_ENVELOPE",
                "expect_line": 0,
            },
            {
                "id": "dyn_e00_json_steps_32",
                "policy": "empty",
                "input": json.dumps({
                    "needs": ["NONE"],
                    "steps": [{"op": "SET", "dst": "A", "val": 1} for _ in range(31)] + [{"op": "RET", "ref": "A"}],
                }),
                "expect_ok": False,
                "expect_code": "E00_ENVELOPE",
                "expect_line": 1,
            },
        ])

        cases = [{"id": v["id"], "input": v["input"], "policy": policies[v["policy"]]} for v in vectors]
        js_results, js_presets = _run_js_batch(cases)

        self.assertEqual(len(js_results), len(vectors))

        for vec, js_res in zip(vectors, js_results):
            py_res = _run_py_case(vec["input"], policies[vec["policy"]])
            with self.subTest(vector=vec["id"]):
                self.assertEqual(py_res["ok"], vec["expect_ok"], f"Python mismatch: {py_res}")
                if vec["expect_ok"]:
                    self.assertTrue(py_res["roundtrip_ok"], "Python bijection roundtrip failed")
                    self.assertTrue(js_res["roundtrip_ok"], "JS bijection roundtrip failed")
                    if "expect_max_tier" in vec:
                        self.assertEqual(py_res["max_tier"], vec["expect_max_tier"])
                    if "expect_hat" in vec:
                        self.assertEqual(py_res["requires_hat"], vec["expect_hat"])
                else:
                    self.assertEqual(py_res["code"], vec["expect_code"], f"Python code mismatch: {py_res}")
                    if "expect_line" in vec:
                        self.assertEqual(py_res["line"], vec["expect_line"], f"Python line mismatch: {py_res}")
                self.assertEqual(py_res, js_res, f"Python != JS for {vec['id']}")

        # Verify wire/JSON canonical AST equality on paired vectors
        by_id = {v["id"]: _run_py_case(v["input"], policies[v["policy"]]) for v in vectors}
        for wire_id, json_id in [
            ("preset_wire_ok", "preset_json_ok"),
            ("wire_need_none_pure", "json_need_none_pure"),
            ("wire_sql_str_args_and_put_post_run_lock_wait_log", "json_sql_str_args_and_put_post_run_lock_wait_log"),
            ("wire_del_send_ask_err_term", "json_del_send_ask_err_term"),
        ]:
            with self.subTest(pair=(wire_id, json_id)):
                self.assertEqual(by_id[wire_id]["canonical_wire"], by_id[json_id]["canonical_wire"])
                self.assertEqual(by_id[wire_id]["projection_lines"], by_id[json_id]["projection_lines"])

        # Verify all 6 site PRESETS match Python 1:1
        self.assertEqual(set(js_presets.keys()), {"wire_ok", "json_ok", "atk_cap", "atk_pay", "atk_scope", "atk_taint"})
        for name, item in js_presets.items():
            with self.subTest(site_preset=name):
                py_res = _run_py_case(item["input"], item["policy"])
                self.assertEqual(py_res, item["js"], f"Site preset {name} diverged between Python and JS")


if __name__ == "__main__":
    unittest.main()
