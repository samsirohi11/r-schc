#!/usr/bin/env python3
"""Focused checks for the local rule2sor fixture compatibility seam."""

from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import cbor2
import rule2sor.gen_rulemanager as installed_rule2sor


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "regenerate_core_sor.py"
RULES = ROOT / "fixtures" / "core" / "core.json"
SOR = ROOT / "fixtures" / "core" / "core.sor"


def load_generator_module():
    spec = importlib.util.spec_from_file_location("regenerate_core_sor", SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def registry_stub():
    return SimpleNamespace(
        FIELD__DEFAULT_PROPERTY=copy.deepcopy(
            installed_rule2sor.FIELD__DEFAULT_PROPERTY
        ),
        YANG_ID=dict(installed_rule2sor.YANG_ID),
        T_ALGO_DIRECT=getattr(installed_rule2sor, "T_ALGO_DIRECT", "DIRECT"),
    )


def target_list_count(value):
    if isinstance(value, dict):
        return (1 if 9 in value else 0) + sum(
            target_list_count(child) for child in value.values()
        )
    if isinstance(value, list):
        return sum(target_list_count(child) for child in value)
    return 0


class RegenerateCoreSorCompatibilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.generator = load_generator_module()

    def test_complete_custom_inventory_is_registered(self):
        module = registry_stub()
        module.FIELD__DEFAULT_PROPERTY.pop("ICMPV6.MTU", None)
        module.FIELD__DEFAULT_PROPERTY.pop("ICMPV6.POINTER", None)
        module.YANG_ID.pop("ICMPV6.MTU", None)
        module.YANG_ID.pop("ICMPV6.POINTER", None)

        self.generator.register_fixture_compatibility(module, RULES)

        self.assertEqual(
            {definition.field_id for definition in self.generator.CUSTOM_FIELD_DEFINITIONS},
            {"ICMPV6.MTU", "ICMPV6.POINTER"},
        )
        for definition in self.generator.CUSTOM_FIELD_DEFINITIONS:
            self.assertEqual(
                module.FIELD__DEFAULT_PROPERTY[definition.field_id],
                {
                    "FL": definition.field_length,
                    "TYPE": definition.value_type,
                    "ALGO": module.T_ALGO_DIRECT,
                },
            )
            self.assertEqual(
                module.YANG_ID[definition.field_id], definition.yang_identifier
            )
        self.assertEqual(module.YANG_ID["var_bit"], "fl-variable-bits")

    def test_compatible_existing_definition_is_accepted(self):
        module = registry_stub()
        for definition in self.generator.CUSTOM_FIELD_DEFINITIONS:
            module.FIELD__DEFAULT_PROPERTY[definition.field_id] = {
                "FL": definition.field_length,
                "TYPE": definition.value_type,
                "ALGO": module.T_ALGO_DIRECT,
            }
            module.YANG_ID[definition.field_id] = definition.yang_identifier

        self.generator.register_fixture_compatibility(module, RULES)

    def test_incompatible_existing_definition_is_rejected(self):
        module = registry_stub()
        module.FIELD__DEFAULT_PROPERTY["ICMPV6.MTU"] = {
            "FL": 16,
            "TYPE": int,
            "ALGO": module.T_ALGO_DIRECT,
        }

        with self.assertRaisesRegex(
            ValueError, "incompatible rule2sor definition for ICMPV6.MTU"
        ):
            self.generator.register_fixture_compatibility(module, RULES)

    def test_normal_command_reproduces_checked_in_sor_and_target_count(self):
        with tempfile.TemporaryDirectory(prefix="r-schc-core-sor-test-") as directory:
            output = Path(directory) / "core.sor"
            result = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--output",
                    str(output),
                    "--compare",
                    str(SOR),
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
            self.assertEqual(output.read_bytes(), SOR.read_bytes())
            self.assertEqual(output.stat().st_size, 5940)
            self.assertEqual(target_list_count(cbor2.loads(output.read_bytes())), 144)


if __name__ == "__main__":
    unittest.main()
