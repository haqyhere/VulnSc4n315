"""3-Tier Target Ownership Verification & Legal Authorization Gate (UU ITE / CFAA / NIST SP 800-115)."""

from __future__ import annotations

import asyncio
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import dns.resolver
from bs4 import BeautifulSoup

from vulnsc4nn315.config import PolicyConfig
from vulnsc4nn315.models import (
    ScanMode,
    TargetTier,
    VerificationChallenge,
    VerificationMethod,
    utc_now_iso,
)
from vulnsc4nn315.storage.database import LocalDatabase
from vulnsc4nn315.transport.safe_http import (
    CanonicalTarget,
    SafeHTTPTransport,
    resolve_and_pin_target,
)


class AuthorizationRequiredError(Exception):
    """Raised when a target is not authorized/verified for scanning."""

    def __init__(self, message: str, tier: TargetTier, host: str, canonical_origin: str) -> None:
        super().__init__(message)
        self.tier = tier
        self.host = host
        self.canonical_origin = canonical_origin


class AuthorizationGate:
    """Enforces 3-Tier authorization, RoE acceptance, and ownership verification."""

    def __init__(self, policy: PolicyConfig, db: LocalDatabase) -> None:
        self.policy = policy
        self.db = db

    def init_verification_challenge(self, raw_url: str) -> VerificationChallenge:
        target = resolve_and_pin_target(raw_url)
        if target.tier == TargetTier.TIER2_PRIVATE_LAN and not self.policy.allow_internal_lan:
            raise AuthorizationRequiredError(
                "Target berada di jaringan internal LAN (RFC1918). Aktifkan 'allow_internal_lan: true' "
                "di config/policy.yaml untuk melakukan verifikasi atau pemindaian LAN.",
                tier=target.tier,
                host=target.host,
                canonical_origin=target.canonical_origin,
            )
        target_row = self.db.upsert_target(target.canonical_origin, target.host, target.tier)
        token = f"vs315-{secrets.token_hex(16)}"
        verif = self.db.create_verification(target_row["id"], token)

        self.db.append_audit_log(
            action="VERIFICATION_INIT",
            target_host=target.host,
            details={
                "verification_id": verif["id"],
                "tier": target.tier.value,
                "canonical_origin": target.canonical_origin,
            },
        )

        instructions = {
            "DNS_TXT": f"Tambahkan DNS TXT record pada '_vulnsc4nn315-verify.{target.host}' dengan nilai: vulnsc4nn315-verify={token}",
            "WELL_KNOWN": f"Buat berkas teks biasa pada '{target.canonical_origin}/.well-known/vulnsc4nn315-verify.txt' berisi: {token}",
            "HTML_META": f"Sisipkan tag pada <head> halaman utama '{target.canonical_origin}/': <meta name=\"vulnsc4nn315-verify\" content=\"{token}\">",
        }

        return VerificationChallenge(
            verification_id=verif["id"],
            target_id=target_row["id"],
            canonical_origin=target.canonical_origin,
            host=target.host,
            tier=target.tier,
            token=token,
            status="PENDING",
            instructions=instructions,
        )

    @staticmethod
    def _resolve_dns_txt_sync(host: str, token: str) -> tuple[bool, str]:
        try:
            resolver = dns.resolver.Resolver()
            resolver.lifetime = 6.0
            answers = resolver.resolve(f"_vulnsc4nn315-verify.{host}", "TXT")
            for rdata in answers:
                txt_val = "".join(
                    part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part)
                    for part in rdata.strings
                )
                if f"vulnsc4nn315-verify={token}" in txt_val or token in txt_val:
                    return True, ""
            return False, f"TXT record '_vulnsc4nn315-verify.{host}' ditemukan namun token tidak cocok."
        except Exception as exc:
            return False, f"DNS TXT '_vulnsc4nn315-verify.{host}' tidak ditemukan ({exc})."

    async def check_verification(
        self, verification_id: str, method: VerificationMethod
    ) -> dict[str, Any]:
        verif = await asyncio.to_thread(self.db.get_verification, verification_id)
        if not verif:
            return {"verified": False, "reason": "Verification ID tidak ditemukan."}

        token = verif["token"]
        host = verif["host"]
        origin = verif["canonical_origin"]
        tier = TargetTier(verif["tier"])

        if tier == TargetTier.TIER2_PRIVATE_LAN and not self.policy.allow_internal_lan:
            raise AuthorizationRequiredError(
                "Verifikasi target jaringan internal LAN (RFC1918) ditolak karena 'allow_internal_lan' nonaktif.",
                tier=tier,
                host=host,
                canonical_origin=origin,
            )

        matched = False
        reason = ""

        if method == VerificationMethod.DNS_TXT:
            matched, reason = await asyncio.to_thread(self._resolve_dns_txt_sync, host, token)

        elif method == VerificationMethod.WELL_KNOWN:
            transport = SafeHTTPTransport(self.policy, allowed_host=host, allowed_tier=tier)
            try:
                resp = await transport.request(
                    "GET",
                    f"{origin}/.well-known/vulnsc4nn315-verify.txt",
                    follow_redirects=False,
                    max_bytes=4096,
                )
                if resp.status_code == 200 and token in resp.text.strip():
                    matched = True
                else:
                    reason = (
                        f"Berkas /.well-known/vulnsc4nn315-verify.txt mengembalikan HTTP {resp.status_code} "
                        "atau token tidak cocok."
                    )
            except Exception as exc:
                reason = f"Gagal mengakses /.well-known/vulnsc4nn315-verify.txt: {exc}"

        elif method == VerificationMethod.HTML_META:
            transport = SafeHTTPTransport(self.policy, allowed_host=host, allowed_tier=tier)
            try:
                resp = await transport.request("GET", f"{origin}/", follow_redirects=True, max_bytes=262144)
                if resp.status_code == 200:
                    soup = BeautifulSoup(resp.text, "html.parser")
                    meta = soup.find("meta", attrs={"name": "vulnsc4nn315-verify"})
                    if meta and str(meta.get("content", "")).strip() == token:
                        matched = True
                    else:
                        reason = "Tag <meta name='vulnsc4nn315-verify'> dengan token cocok tidak ditemukan."
                else:
                    reason = f"Halaman utama mengembalikan HTTP {resp.status_code}."
            except Exception as exc:
                reason = f"Gagal memeriksa HTML meta tag: {exc}"
        else:
            reason = f"Metode verifikasi '{method.value}' tidak valid untuk cek otomatis."

        if matched:
            now_dt = datetime.now(timezone.utc)
            exp_dt = now_dt + timedelta(hours=self.policy.verification_ttl_hours)
            await asyncio.to_thread(
                self.db.mark_verification_verified,
                verification_id,
                method.value,
                now_dt.isoformat(),
                exp_dt.isoformat(),
            )
            await asyncio.to_thread(
                self.db.append_audit_log,
                action="VERIFICATION_SUCCEEDED",
                target_host=host,
                details={
                    "verification_id": verification_id,
                    "method": method.value,
                    "expires_at": exp_dt.isoformat(),
                },
            )
            return {
                "verified": True,
                "method": method.value,
                "verified_at": now_dt.isoformat(),
                "expires_at": exp_dt.isoformat(),
            }

        await asyncio.to_thread(
            self.db.append_audit_log,
            action="VERIFICATION_FAILED",
            target_host=host,
            details={"verification_id": verification_id, "method": method.value, "reason": reason},
        )
        return {"verified": False, "reason": reason}

    def authorize_scan(
        self,
        raw_url: str,
        roe_accepted: bool,
        lan_attestation: bool = False,
        operator_label: str = "local-operator",
        scan_mode: ScanMode = ScanMode.OWNED_VERIFIED,
        vdp_program_url: str | None = None,
        vdp_in_scope_attested: bool = False,
    ) -> tuple[CanonicalTarget, dict[str, Any], dict[str, Any]]:
        """Validate target, check Tier 1/2/3 or Bug Bounty VDP Passive authorization, and return RoE snapshot."""
        if self.policy.require_roe_acceptance and not roe_accepted:
            raise PermissionError(
                "Persetujuan Rules of Engagement (RoE) wajib dicentang sebelum memulai pemindaian."
            )

        target = resolve_and_pin_target(raw_url)
        target_row = self.db.upsert_target(target.canonical_origin, target.host, target.tier)
        now_iso = utc_now_iso()
        passive_only_lock = False
        vdp_ref_clean: str | None = None

        if target.tier == TargetTier.TIER1_LOCAL:
            auth_method = VerificationMethod.LOCAL_LOOPBACK.value
            verif_ref = "localhost-dev-mode"
            if scan_mode == ScanMode.BUG_BOUNTY_VDP:
                passive_only_lock = True

        elif target.tier == TargetTier.TIER2_PRIVATE_LAN:
            if not self.policy.allow_internal_lan:
                raise AuthorizationRequiredError(
                    "Target berada di jaringan internal LAN (RFC1918). Aktifkan 'allow_internal_lan: true' "
                    "di config/policy.yaml dan nyatakan otorisasi internal untuk memindai LAN.",
                    tier=target.tier,
                    host=target.host,
                    canonical_origin=target.canonical_origin,
                )
            if not lan_attestation:
                raise AuthorizationRequiredError(
                    "Pemindaian target jaringan internal LAN memerlukan pernyataan otorisasi internal (lan_attestation).",
                    tier=target.tier,
                    host=target.host,
                    canonical_origin=target.canonical_origin,
                )
            auth_method = VerificationMethod.INTERNAL_LAN_ATTESTATION.value
            verif_ref = "internal-lan-attested"

        elif scan_mode == ScanMode.BUG_BOUNTY_VDP:
            # Bug Bounty / VDP Mode: Strictly Passive-Only (Domain 9 active probing HARD-LOCKED OFF)
            prog = (vdp_program_url or "").strip()
            if not vdp_in_scope_attested:
                raise PermissionError(
                    "Pada Mode Bug Bounty / VDP, Anda wajib mencentang deklarasi bahwa target berada di dalam Scope program resmi."
                )
            if not (prog.startswith("https://") or prog.startswith("http://")) or len(prog) < 12:
                raise PermissionError(
                    "Masukkan URL Program Bug Bounty / VDP yang valid (contoh: https://hackerone.com/..., https://bugcrowd.com/..., atau https://<target>/.well-known/security.txt)."
                )
            auth_method = VerificationMethod.BUG_BOUNTY_VDP_PASSIVE.value
            verif_ref = prog
            vdp_ref_clean = prog
            passive_only_lock = True

        else:
            # TIER 3 PUBLIC (Owned Mode): Strict cryptographic ownership verification required!
            active = self.db.get_active_verification(target_row["id"], now_iso)
            if not active:
                self.db.append_audit_log(
                    action="SCAN_DENIED_UNVERIFIED",
                    target_host=target.host,
                    actor_label=operator_label,
                    details={"canonical_origin": target.canonical_origin, "tier": target.tier.value},
                )
                raise AuthorizationRequiredError(
                    f"Target publik '{target.host}' belum terverifikasi kepemilikannya. "
                    "Verifikasi kepemilikan (DNS TXT / well-known / meta), atau gunakan Mode Bug Bounty / VDP (Passive-Only) jika target memiliki program resmi.",
                    tier=target.tier,
                    host=target.host,
                    canonical_origin=target.canonical_origin,
                )
            auth_method = active["method"]
            verif_ref = active["id"]

        roe_snapshot = {
            "roe_accepted_at": now_iso,
            "operator_label": operator_label,
            "canonical_origin": target.canonical_origin,
            "scope_lock_host": target.host,
            "pinned_ip": target.pinned_ip,
            "tier": target.tier.value,
            "scan_mode": scan_mode.value,
            "authorization_method": auth_method,
            "verification_ref": verif_ref,
            "vdp_program_url": vdp_ref_clean,
            "passive_only_lock": passive_only_lock,
            "safe_mode": "STRICT_PASSIVE_VDP" if passive_only_lock else "NON_INTRUSIVE_READ_ONLY",
        }
        return target, target_row, roe_snapshot
