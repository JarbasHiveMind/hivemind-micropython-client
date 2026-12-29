"""The mip manifest must install every module used by the client."""
import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class TestPackage(unittest.TestCase):
    def test_mip_lists_every_module_once(self):
        manifest = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
        modules = [path.relative_to(ROOT).as_posix()
                   for path in (ROOT / "hivemind").rglob("*.py")]
        self.assertCountEqual(
            [target for target, _ in manifest["urls"] if target.endswith(".py")],
            modules,
        )
