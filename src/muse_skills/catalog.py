"""Compiled 300-skill registry with mandatory Ed25519 + ML-DSA-65 startup signature verification."""

from __future__ import annotations

import json
import pathlib
from dataclasses import dataclass

from muse_skills.catalog_data import RAW_SKILL_ROWS
from muse_skills.exceptions import CryptographicIntegrityError, SecurityViolationError
from muse_skills.pqc.hybrid import (
    HybridDetachedSignature,
    HybridSigningKeypair,
    HybridVerifierPublicKey,
)
from muse_skills.security.audit import (
    ensure_secure_directory,
    read_secure_file_0600,
    write_secure_file_0600,
)
from muse_skills.security.contracts import ChannelMode, SkillSpec


def _parse_channel_mode(raw: str) -> ChannelMode:
    for mode in ChannelMode:
        if mode.value == raw:
            return mode
    raise SecurityViolationError(f"Unknown ChannelMode in skill manifest: {raw!r}")


def compile_builtin_manifest_bytes() -> bytes:
    """Compile all 300 deterministic skill entries into canonical JSON manifest bytes."""
    entries = []
    for sid, cat, title, platform, channel, hitl, local_sec, sla in RAW_SKILL_ROWS:
        # Validate contract invariants at compile time
        spec = SkillSpec(
            skill_id=sid,
            category=cat,
            title=title,
            platform=platform,
            channel_mode=_parse_channel_mode(channel),
            requires_hitl=hitl,
            local_display_only_secrets=local_sec,
            staleness_sla_seconds=sla,
        )
        entries.append(
            {
                "category": spec.category,
                "channel_mode": spec.channel_mode.value,
                "local_display_only_secrets": spec.local_display_only_secrets,
                "platform": spec.platform,
                "requires_hitl": spec.requires_hitl,
                "skill_id": spec.skill_id,
                "staleness_sla_seconds": spec.staleness_sla_seconds,
                "title": spec.title,
            }
        )
    payload = {
        "schema_version": "2.0",
        "skill_count": len(entries),
        "skills": entries,
    }
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )


@dataclass(frozen=True, slots=True)
class SkillRegistry:
    """Immutable, PQC-signature-verified registry of SkillSpec contracts."""

    skills: dict[str, SkillSpec]

    def get(self, skill_id: str) -> SkillSpec:
        if skill_id not in self.skills:
            raise KeyError(f"Unknown skill_id: {skill_id!r}")
        return self.skills[skill_id]

    def __len__(self) -> int:
        return len(self.skills)

    @classmethod
    def from_signed_manifest_bytes(
        cls,
        manifest_bytes: bytes,
        signature: HybridDetachedSignature,
        verifier_key: HybridVerifierPublicKey,
    ) -> SkillRegistry:
        """Verify Ed25519 + ML-DSA-65 detached signature before parsing or loading any SkillSpec."""
        verifier_key.verify_detached(manifest_bytes, signature)

        try:
            decoded = json.loads(manifest_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CryptographicIntegrityError("Corrupted skill manifest JSON payload.") from exc

        if not isinstance(decoded, dict) or not isinstance(decoded.get("skills"), list):
            raise CryptographicIntegrityError("Invalid skill manifest top-level schema.")

        registry: dict[str, SkillSpec] = {}
        for item in decoded["skills"]:
            if not isinstance(item, dict):
                raise CryptographicIntegrityError("Invalid skill entry in manifest.")
            raw_sla = item.get("staleness_sla_seconds")
            if raw_sla is not None and (isinstance(raw_sla, bool) or not isinstance(raw_sla, int)):
                raise CryptographicIntegrityError("Invalid staleness_sla_seconds in manifest.")
            spec = SkillSpec(
                skill_id=str(item["skill_id"]),
                category=str(item["category"]),
                title=str(item["title"]),
                platform=str(item["platform"]),
                channel_mode=_parse_channel_mode(str(item["channel_mode"])),
                requires_hitl=bool(item["requires_hitl"]),
                local_display_only_secrets=bool(item["local_display_only_secrets"]),
                staleness_sla_seconds=raw_sla,
            )
            if spec.skill_id in registry:
                raise CryptographicIntegrityError(
                    f"Duplicate skill_id in manifest: {spec.skill_id}"
                )
            registry[spec.skill_id] = spec

        return cls(skills=registry)

    @classmethod
    def write_and_sign_bundle(
        cls,
        runtime_dir: pathlib.Path,
        signer: HybridSigningKeypair,
        *,
        manifest_bytes: bytes | None = None,
    ) -> tuple[pathlib.Path, pathlib.Path]:
        """Write 0600 manifest and Ed25519 + ML-DSA-65 detached signature in 0700 dir."""
        sec_dir = ensure_secure_directory(runtime_dir)
        payload = manifest_bytes if manifest_bytes is not None else compile_builtin_manifest_bytes()
        sig = signer.sign_detached(payload)
        manifest_path = sec_dir / "skills_manifest.json"
        sig_path = sec_dir / "skills_manifest.sig"
        write_secure_file_0600(manifest_path, payload)
        write_secure_file_0600(sig_path, sig.to_json_bytes())
        return manifest_path, sig_path

    @classmethod
    def load_verified_bundle(
        cls,
        runtime_dir: pathlib.Path,
        verifier_key: HybridVerifierPublicKey,
    ) -> SkillRegistry:
        """Verify 0700/0600 permissions and Ed25519 + ML-DSA-65 signature at startup before load."""
        sec_dir = ensure_secure_directory(runtime_dir)
        manifest_bytes = read_secure_file_0600(sec_dir / "skills_manifest.json")
        sig_bytes = read_secure_file_0600(sec_dir / "skills_manifest.sig")
        signature = HybridDetachedSignature.from_json_bytes(sig_bytes)
        return cls.from_signed_manifest_bytes(manifest_bytes, signature, verifier_key)
