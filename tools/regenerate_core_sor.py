#!/usr/bin/env python3
"""Regenerate a CORECONF SOR from the canonical OpenSCHC corpus.

This tool imports RuleManager directly from either a caller-supplied rule2sor
checkout or the installed Python package. It never writes the committed SOR
unless the caller explicitly chooses that path as --output.
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
CORE_DIR = REPO_ROOT / "fixtures" / "core"
DEFAULT_RULES = CORE_DIR / "core.json"
DEFAULT_SID = CORE_DIR / "ietf-schc@2026-05-07.sid"
COMMITTED_SOR = CORE_DIR / "core.sor"


@dataclass(frozen=True)
class CustomFieldDefinition:
    """Compatibility definition for a field absent from rule2sor 0.1.0."""

    field_id: str
    field_length: int
    value_type: type
    yang_identifier: str


CUSTOM_FIELD_DEFINITIONS = (
    CustomFieldDefinition("ICMPV6.MTU", 32, int, "fid-icmpv6-mtu"),
    CustomFieldDefinition("ICMPV6.POINTER", 32, int, "fid-icmpv6-pointer"),
)

# rule2sor 0.1.0 uses the singular spelling, while the accepted SID fixture
# and the generated baseline use the modeled plural identity.
FIELD_LENGTH_YANG_IDENTIFIERS = {"var_bit": "fl-variable-bits"}


def add_rule2sor_root(root: Path) -> None:
    """Make a rule2sor checkout importable without changing that checkout."""
    root = root.expanduser().resolve()
    candidates = [root]
    if (root / "__init__.py").is_file():
        candidates.append(root.parent)
    for candidate in reversed(candidates):
        sys.path.insert(0, str(candidate))


def load_rule_manager(rule2sor_root: Path | None):
    """Load the rule2sor module from a checkout or the installed package."""
    if rule2sor_root is not None:
        add_rule2sor_root(rule2sor_root)
    try:
        return importlib.import_module("rule2sor.gen_rulemanager")
    except ImportError as error:
        source = f" from {rule2sor_root}" if rule2sor_root else ""
        raise SystemExit(
            f"unable to import rule2sor.gen_rulemanager{source}: {error}"
        ) from error


def _rule_fields(rules_path: Path) -> list[dict]:
    """Load compression entries used to audit the compatibility inventory."""
    rules = json.loads(rules_path.read_text())
    if not isinstance(rules, list):
        raise ValueError(f"expected a rule list in {rules_path}")
    return [
        entry
        for rule in rules
        for entry in rule.get("Compression", [])
    ]


def _field_is_native(module, field_id: str) -> bool:
    """Mirror rule2sor's native field recognition without changing its code."""
    return "COAP.option" in field_id or field_id.upper() in module.FIELD__DEFAULT_PROPERTY


def _validate_or_register_field(module, definition: CustomFieldDefinition) -> None:
    """Register one field, or validate a compatible existing definition."""
    try:
        properties = module.FIELD__DEFAULT_PROPERTY
        yang_ids = module.YANG_ID
    except AttributeError as error:
        raise ValueError(
            "rule2sor exposes no FIELD__DEFAULT_PROPERTY/YANG_ID compatibility registries"
        ) from error

    algorithm = getattr(module, "T_ALGO_DIRECT", "DIRECT")
    expected = {
        "FL": definition.field_length,
        "TYPE": definition.value_type,
        "ALGO": algorithm,
    }
    current = properties.get(definition.field_id)
    if current is None:
        properties[definition.field_id] = expected.copy()
    else:
        conflicts = {
            key: (current.get(key), value)
            for key, value in expected.items()
            if current.get(key) != value
        }
        if conflicts:
            raise ValueError(
                f"incompatible rule2sor definition for {definition.field_id}: {conflicts}"
            )

    current_yang = yang_ids.get(definition.field_id)
    if current_yang is None:
        yang_ids[definition.field_id] = definition.yang_identifier
    elif current_yang != definition.yang_identifier:
        raise ValueError(
            f"incompatible rule2sor YANG identity for {definition.field_id}: "
            f"{current_yang!r} != {definition.yang_identifier!r}"
        )


def register_fixture_compatibility(module, rules_path: Path) -> None:
    """Make the accepted fixture explicit to rule2sor's extension seam.

    rule2sor 0.1.0 has no public custom-field registration API. Its two module
    registries are therefore the narrow compatibility seam for these modeled
    ICMPv6 fields. The source fixture and SID remain authoritative; this layer
    only supplies metadata that the encoder needs to serialize them.
    """
    fields = _rule_fields(rules_path)
    field_ids = {entry["FID"] for entry in fields}
    custom_ids = {definition.field_id for definition in CUSTOM_FIELD_DEFINITIONS}
    unknown_before = {
        field_id for field_id in field_ids if not _field_is_native(module, field_id)
    }
    unexpected = unknown_before - custom_ids
    missing = custom_ids - field_ids
    if unexpected:
        raise ValueError(
            "rule2sor has additional unrecognized fixture fields: "
            + ", ".join(sorted(unexpected))
        )
    if missing:
        raise ValueError(
            "custom compatibility definitions are not used by the fixture: "
            + ", ".join(sorted(missing))
        )

    for definition in CUSTOM_FIELD_DEFINITIONS:
        _validate_or_register_field(module, definition)
        entries = [entry for entry in fields if entry["FID"] == definition.field_id]
        for entry in entries:
            if (
                entry.get("FL") != definition.field_length
                or type(entry.get("TV")) is not definition.value_type
                or entry.get("MO") != "equal"
                or entry.get("CDA") != "not-sent"
            ):
                raise ValueError(
                    f"fixture semantics for {definition.field_id} do not match its "
                    "declared compatibility definition"
                )

    for source_name, yang_identifier in FIELD_LENGTH_YANG_IDENTIFIERS.items():
        current = module.YANG_ID.get(source_name)
        if current is None:
            module.YANG_ID[source_name] = yang_identifier
        elif current == yang_identifier:
            pass
        elif current == "fl-variable-bit":
            # This is the known rule2sor 0.1.0 spelling mismatch. Do not hide
            # other conflicts in caller-supplied packages.
            module.YANG_ID[source_name] = yang_identifier
        else:
            raise ValueError(
                f"incompatible rule2sor YANG identity for field length {source_name}: "
                f"{current!r} != {yang_identifier!r}"
            )

    remaining = {
        field_id for field_id in field_ids if not _field_is_native(module, field_id)
    }
    if remaining:
        raise ValueError(
            "fixture fields remain unregistered after compatibility setup: "
            + ", ".join(sorted(remaining))
        )


def validate_fixture_sids(manager) -> None:
    """Fail before encoding if the supplied SID file lacks required identities."""
    required = [definition.yang_identifier for definition in CUSTOM_FIELD_DEFINITIONS]
    required.extend(FIELD_LENGTH_YANG_IDENTIFIERS.values())
    missing = [
        identifier
        for identifier in required
        if manager.sid_search_for(name=identifier, space="identity") is None
    ]
    if missing:
        raise ValueError(
            "SID file is missing rule2sor compatibility identities: "
            + ", ".join(sorted(set(missing)))
        )


def assert_fixture_count() -> None:
    """Prevent this helper from silently growing the canonical fixture set."""
    files = [path for path in CORE_DIR.iterdir() if path.is_file()]
    if len(files) != 4:
        raise SystemExit(
            f"expected exactly four fixtures under {CORE_DIR}, found {len(files)}"
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--rule2sor-root",
        type=Path,
        help="rule2sor checkout root or package directory; omit to use installed package",
    )
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    parser.add_argument("--sid", type=Path, default=DEFAULT_SID)
    parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="explicit output or temporary path; this tool never chooses a committed path",
    )
    parser.add_argument(
        "--compare",
        type=Path,
        help="compare the generated bytes against this path after writing output",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    assert_fixture_count()
    rule_manager_module = load_rule_manager(args.rule2sor_root)
    try:
        register_fixture_compatibility(rule_manager_module, args.rules)
        manager = rule_manager_module.RuleManager()
        manager.Add(file=str(args.rules), device="test:device1")
        manager.add_sid_file(str(args.sid))
        validate_fixture_sids(manager)
        sor = manager.to_coreconf()
    except ValueError as error:
        raise SystemExit(f"rule2sor fixture compatibility error: {error}") from error

    args.output.expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(sor)
    print(f"wrote {args.output} ({len(sor)} bytes)")

    if args.compare is not None:
        expected = args.compare.read_bytes()
        if sor != expected:
            print(f"byte mismatch: generated output differs from {args.compare}", file=sys.stderr)
            return 1
        print(f"byte-identical to {args.compare}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
