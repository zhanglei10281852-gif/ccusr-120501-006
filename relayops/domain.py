"""Business domain services for the relief relay integration.

These classes encode the rules from the scenario brief and the fixture
documents; the orchestration in :mod:`relayops.drill` drives a concrete joint
rehearsal and records evidence.  The modules are intentionally framework-free
so the same services are exercised by the unit tests.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from .codecs import OP_CORRECT, OP_RETURN, OP_TAKEOVER, OP_RECEIVE


# ---------------------------------------------------------------------------
# Catalogs, short codes and substitute policy
# ---------------------------------------------------------------------------

@dataclass
class Decision:
    allowed: bool
    code: str
    reason: str


class CatalogRegistry:
    """Material catalog versions plus the two identity schemes.

    * Old counter readers key one-dimensional short codes by
      ``(device_boot, short_code)`` -- the same digits can name different
      materials on different boots (``pickup-register.json`` lookup).
    * New near-field reads carry a raw tag resolved through
      ``beam-reads.json`` identities to ``batch:serial``.
    """

    def __init__(self, world):
        self.world = world
        self.material = world.material
        self.catalog_rows = list(world.material["catalog"])
        self.crate_defs = {c["id"]: c for c in world.material["crate"]}
        self.approvals: list[dict] = list(world.material["approval"])
        self.runtime_approvals: list[dict] = []
        self.short_index: dict[tuple[int, int], dict] = {
            (r["device_boot"], r["short_code"]): r
            for r in world.register["lookup"]
        }
        self.tag_index: dict[int, str] = {
            i["raw"]: i["article"] for i in world.beam["identities"]
        }
        # The clinic follow-up supplies the second near-field identity table
        # (raw tag -> batch:serial) for tags 1272..1275.
        for raw, article in world.joint.get("identities", {}).items():
            self.tag_index.setdefault(int(raw), article)
        # case id -> reassembled handheld form (frames.bin)
        self.request_forms: dict[str, dict] = {}
        for form in world.frame_messages.values():
            self.request_forms[form["case"]] = form

    def register_request_form(self, form: dict) -> None:
        self.request_forms[form["case"]] = form

    def add_approval(self, approval: dict) -> None:
        self.runtime_approvals.append(approval)

    def batch_row(self, batch: str) -> dict | None:
        for row in self.catalog_rows:
            if row["batch"] == batch:
                return row
        return None

    def resolve_short(self, device_boot: int, short_code: int) -> str | None:
        entry = self.short_index.get((device_boot, short_code))
        return entry["article"] if entry else None

    def resolve_tag(self, raw_tag: int) -> str | None:
        return self.tag_index.get(raw_tag)

    def approval_for(self, case_id: str) -> dict | None:
        for appr in self.approvals + self.runtime_approvals:
            if appr["request"] == case_id:
                return appr
        return None

    def propose_batch(self, case_id: str, batch: str) -> Decision:
        """Substitute / change policy: the case approval lists legal batches."""
        appr = self.approval_for(case_id)
        if appr is None:
            return Decision(False, "no-approval",
                            f"case {case_id} has no approval record")
        if batch in appr["allows"]:
            return Decision(True, "approved-batch",
                            f"{case_id} approval {appr['request']} allows {batch}")
        allowed = ",".join(appr["allows"])
        form = self.request_forms.get(case_id, {})
        spec_note = ""
        if form:
            spec_note = f"; field request items={form.get('items')} edition={form.get('edition')}"
        return Decision(
            False, "batch-mismatch",
            f"reported batch {batch} is not in {case_id} allowed [{allowed}]"
            f" (qty {appr['quantity']}){spec_note}")

    def accessory_spec(self, case_id: str) -> list[str]:
        form = self.request_forms.get(case_id)
        return list(form.get("items", [])) if form else []


# ---------------------------------------------------------------------------
# Independent box / gate / RFID event ledger
# ---------------------------------------------------------------------------

@dataclass
class LocationFact:
    at: int | None
    article: str
    container: str
    source: str
    mode: str | None = None
    seal: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)


class BoxLedger:
    """Merges independent box-end streams without assuming they agree.

    Sources stay tagged by origin (box report, optical gate, near-field,
    RFID, scan change, counter roster, joint trigger, driver hand-off).
    """

    # Facility numeric crate indexes seen in platen/gate data -> container ids.
    CRATE_INDEX_MAP = {
        4: "box-v4",      # scale-out-4 / gate counter 4, seal ts24 chain
        44: "box-relay-4", # scale-in-44 / gate counter 5, seal ts44 chain
        7: "box-v7",      # clinic crate 7, batch R5-12, seal ts28
        12: "box-x2",      # hill R6-14 reads
        71: "crate#71-return",
        72: "crate#72-driver",
    }

    def __init__(self, catalog: CatalogRegistry):
        self.catalog = catalog
        self.facts: list[LocationFact] = []
        self.gates: list[dict] = []
        self.flags: list[dict] = []

    def add_fact(self, **kw) -> LocationFact:
        fact = LocationFact(**kw)
        self.facts.append(fact)
        return fact

    def map_crate_index(self, index: int) -> str:
        return self.CRATE_INDEX_MAP.get(index, f"crate#{index}")

    def add_gate(self, gate: dict) -> None:
        self.gates.append(dict(gate))

    def timeline(self, article: str) -> list[LocationFact]:
        rows = [f for f in self.facts if f.article == article]
        return sorted(rows, key=lambda f: (f.at is None, f.at if f.at is not None else 0))

    def location_at(self, article: str, at: int) -> LocationFact | None:
        eligible = [f for f in self.timeline(article) if f.at is not None and f.at <= at]
        return eligible[-1] if eligible else None

    def named_reads_around(self, crate_index: int, scan_numbers: set[int]) -> list[LocationFact]:
        return [f for f in self.facts
                if f.container == self.map_crate_index(crate_index)
                and f.detail.get("scan") in scan_numbers]

    def flag(self, code: str, message: str, refs: list[str] | None = None) -> None:
        self.flags.append({"code": code, "message": message, "refs": refs or []})

    def reconcile_container_move(self, article: str, from_container: str,
                                 to_container: str, move_at: int) -> dict:
        """Return the evidence chain for an article moving between containers.

        Enforces the rule that an old container/version read after the move
        must not be counted as a new receipt in the old box.
        """
        chain = [
            {"at": f.at, "container": f.container, "source": f.source,
             "mode": f.mode, "seal": f.seal, "detail": f.detail}
            for f in self.timeline(article)
        ]
        # Only physical container/device streams decide the authoritative
        # box; counter roster / business events describe custody locations.
        physical_sources = {"box_report", "rfid", "near", "near-onboard",
                            "near-clinic", "scan_change", "gate"}
        after = [f for f in self.timeline(article)
                 if f.at is not None and f.at >= move_at
                 and f.source in physical_sources]
        authoritative = after[-1].container if after else None
        stale_old_box_reads = [
            f for f in self.timeline(article)
            if f.container == from_container and f.at is not None and f.at > move_at
            and f.source in {"box_report", "rfid", "near"}
        ]
        return {
            "article": article,
            "from": from_container,
            "to": to_container,
            "move_at": move_at,
            "authoritative_container_after_move": authoritative,
            "stale_old_container_reads": [
                {"at": f.at, "source": f.source, "detail": f.detail}
                for f in stale_old_box_reads],
            "chain": chain,
            "rule": "reads of the old box/version after the verified move "
                    "are history, not a new receipt",
        }


# ---------------------------------------------------------------------------
# Counters, offline eligibility and single-claim authorisations
# ---------------------------------------------------------------------------

@dataclass
class SignPackageVersion:
    epoch: int
    kind: str                 # 'route-signature' | 'signature-change'
    route: str
    original_sha256: str
    verified_at: int
    signer_public: str
    doc: dict[str, Any] = field(default_factory=dict)


@dataclass
class Counter:
    site: str
    device: str
    directory: str
    boot: int | None = None
    safeguard: dict | None = None
    packages: list[SignPackageVersion] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)
    receipts: list[dict] = field(default_factory=list)

    def current_package(self) -> SignPackageVersion | None:
        return max(self.packages, key=lambda p: p.epoch, default=None)


class EligibilityError(PermissionError):
    pass


class GrantAlreadyClaimed(PermissionError):
    pass


class AuthorizationPool:
    """Offline qualification grants with single-use device claims.

    A safeguard package gives a counter a time window, a batch scope, a
    holder and a proof package.  The *claim* of a grant by a concrete device
    identity is a separate fact: once claimed, another old terminal cannot
    simultaneously draw the same authorization.
    """

    def __init__(self):
        self.grants: dict[str, dict] = {}
        self.claims: list[dict] = []

    def issue(self, grant_id: str, *, site: str, holder: str,
              batch_scope: list[str], valid: list[int], proof: str,
              device_id: str) -> dict:
        self.grants[grant_id] = {
            "grant_id": grant_id, "site": site, "holder": holder,
            "batch_scope": batch_scope, "valid": list(valid),
            "proof": proof, "issued_to_device": device_id,
            "claimed_by": None,
        }
        return self.grants[grant_id]

    def claim(self, grant_id: str, device_id: str, at_seconds: int) -> dict:
        grant = self.grants.get(grant_id)
        if grant is None:
            raise KeyError(f"unknown grant {grant_id}")
        lo, hi = grant["valid"]
        if not (lo <= at_seconds <= hi):
            raise EligibilityError(
                f"grant {grant_id} outside window [{lo},{hi}] at {at_seconds}")
        if grant["claimed_by"] is not None:
            raise GrantAlreadyClaimed(
                f"grant {grant_id} already claimed by {grant['claimed_by']}")
        # The device named in the safeguard (or the registered desk device)
        # is the only lawful claimer; a stale/old terminal is rejected.
        if device_id != grant["issued_to_device"]:
            raise EligibilityError(
                f"device {device_id} is not the issued holder "
                f"{grant['issued_to_device']} for grant {grant_id}")
        grant["claimed_by"] = device_id
        claim = {"grant_id": grant_id, "device_id": device_id, "at": at_seconds}
        self.claims.append(claim)
        return claim


class CounterService:
    def __init__(self, catalog: CatalogRegistry):
        self.catalog = catalog
        self.counters: dict[str, Counter] = {}
        self.grants = AuthorizationPool()

    def register(self, site: str, *, device: str, directory: str,
                 boot: int | None = None, safeguard: dict | None = None
                 ) -> Counter:
        counter = Counter(site=site, device=device, directory=directory,
                          boot=boot, safeguard=safeguard)
        self.counters[site] = counter
        return counter

    def get(self, site: str) -> Counter:
        if site not in self.counters:
            raise KeyError(f"no counter registered for site {site}")
        return self.counters[site]

    def check_safeguard(self, safeguard: dict, at_seconds: int,
                         *, holder_present: bool = True,
                         batch: str | None = None) -> tuple[bool, list[str]]:
        reasons: list[str] = []
        lo, hi = safeguard.get("valid", [0, 0])
        if not (lo <= at_seconds <= hi):
            reasons.append(f"outside safeguard window [{lo},{hi}] at {at_seconds}")
        if not holder_present:
            reasons.append("named holder not present at the counter")
        scope = safeguard.get("batch_scope", [])
        if batch is not None and scope and batch not in scope:
            reasons.append(f"batch {batch} outside safeguard scope {scope}")
        if not safeguard.get("proof"):
            reasons.append("safeguard missing proof route reference")
        return (not reasons), reasons

    def attach_package(self, site: str, pkg: SignPackageVersion) -> SignPackageVersion:
        counter = self.get(site)
        # Same epoch + same digest is a re-delivery (idempotent); a different
        # digest at the same epoch is a conflict.
        for existing in counter.packages:
            if existing.epoch == pkg.epoch:
                if existing.original_sha256 == pkg.original_sha256:
                    return existing
                raise FrameConflictLike(
                    f"epoch {pkg.epoch} of {site} has two different packages")
        counter.packages.append(pkg)
        counter.packages.sort(key=lambda p: p.epoch)
        return pkg

    def process_roster_event(self, site: str, event: dict,
                             *, at_seconds: int | None = None,
                             holder_present: bool = True) -> dict:
        """Apply one landed roster event (inspect / actual_pickup / return).

        The event's ``(device_boot, short_code)`` resolves to a real article
        through the counter's own directory; the safeguard must be valid at
        the event time and cover the article batch.  A roster inspection is
        never a hand-over.
        """
        counter = self.get(site)
        at = at_seconds if at_seconds is not None else int(event["at"])
        article = event.get("article") or self.catalog.resolve_short(
            int(event["device_boot"]), int(event["short_code"]))
        if article is None:
            raise EligibilityError(
                f"no directory entry for boot={event['device_boot']} "
                f"short_code={event['short_code']}")
        batch = article.split(":", 1)[0]
        sg = counter.safeguard or {}
        ok, reasons = self.check_safeguard(
            sg, at, holder_present=holder_present, batch=batch)
        kind = event["kind"]
        action = {
            "site": site, "event_id": event.get("id"), "kind": kind,
            "article": article, "at": at, "evidence_ref": event.get("evidence_ref"),
            "count": int(event.get("count", 1)),
            "eligible": ok, "reasons": reasons,
            "handover": False,
        }
        if kind == "inspect":
            action["business_effect"] = "verification-only"
        elif kind == "actual_pickup":
            if not ok:
                action["business_effect"] = "rejected"
            else:
                action["business_effect"] = "pickup-committed"
                action["handover"] = True
        elif kind == "return":
            if not ok:
                action["business_effect"] = "rejected"
            else:
                action["business_effect"] = "return-accepted"
                action["handover"] = True
        else:
            action["business_effect"] = "unknown-kind"
        counter.events.append(action)
        return action


class FrameConflictLike(ValueError):
    pass


# ---------------------------------------------------------------------------
# Warehouse batch ledger and legacy SRL effects
# ---------------------------------------------------------------------------

@dataclass
class ObjectChainEntry:
    seq: int
    crate: str
    article: str
    op: str
    keep_until: int
    previous_id: str
    effect: str
    reversed_by: int | None = None


class Warehouse:
    """Warehouse batch lines plus the object-level SRL verification ledger."""

    def __init__(self, world):
        self.world = world
        self.batch_rows = {row["batch"]: row for row in world.material["catalog"]}
        self.dispatches = list(world.field["independent_warehouse_records"])
        self.chain: dict[str, list[ObjectChainEntry]] = {}
        self.credentials: list[dict] = []

    def apply_srl_entries(self, entries) -> list[ObjectChainEntry]:
        applied = []
        for entry in entries:
            applied.append(self.apply_srl_entry(entry))
        return applied

    def apply_srl_entry(self, entry) -> ObjectChainEntry:
        """Apply one SRL row with the correction/return/takeover semantics."""
        chain = self.chain.setdefault(entry.article, [])
        effect = {
            OP_RECEIVE: "recorded-receipt",
            OP_CORRECT: "authorized-correction",
            OP_RETURN: "physical-return",
            OP_TAKEOVER: "vehicle-takeover",
        }[entry.op]
        obj = ObjectChainEntry(
            seq=entry.seq, crate=entry.crate, article=entry.article,
            op=entry.op, keep_until=entry.keep_until,
            previous_id=entry.previous_id, effect=effect)
        if entry.op == OP_CORRECT:
            # An authorized X corrects the earlier wrong R record for the same
            # article: the mistaken receipt is voided.  When the correction
            # states the goods never moved, no stock was consumed.
            for prior in reversed(chain):
                if prior.op == OP_RECEIVE and prior.reversed_by is None:
                    prior.reversed_by = entry.seq
                    obj.effect = "correction-voids-prior-R"
                    break
        chain.append(obj)
        return obj

    def add_credential(self, **kw) -> dict:
        cred = dict(kw)
        self.credentials.append(cred)
        return cred

    def dispatch_quantity(self, case_id: str | None = None) -> int:
        rows = self.dispatches
        if case_id:
            rows = [r for r in rows if r["case"] == case_id]
        return sum(int(r["quantity"]) for r in rows)

    def valid_recorded_outbound(self, article: str) -> int:
        """Count un-reversed R rows for an article (mis-entries excluded)."""
        total = 0
        for e in self.chain.get(article, []):
            if e.op == OP_RECEIVE and e.reversed_by is None:
                total += 1
        return total

    def physical_returns(self, batch: str | None = None) -> int:
        total = 0
        for article, chain in self.chain.items():
            if batch and not article.startswith(batch + ":"):
                continue
            total += sum(1 for e in chain if e.op == OP_RETURN)
        return total

    def allocatable(self, batch: str) -> dict:
        row = self.batch_rows.get(batch)
        catalog_count = int(row["count"]) if row else 0
        dispatched = sum(int(r["quantity"]) for r in self.dispatches
                         if r["box"] in {c["id"] for c in self.world.material["crate"]}
                         and self._dispatch_batch(r) == batch)
        returned = self.physical_returns(batch)
        return {
            "batch": batch,
            "catalog_count": catalog_count,
            "warehouse_dispatched": dispatched,
            "confirmed_returns": returned,
            "allocatable_after_returns": max(0, catalog_count - dispatched + returned),
        }

    def _dispatch_batch(self, record: dict) -> str | None:
        for crate in self.world.material["crate"]:
            if crate["id"] == record["box"]:
                return crate.get("batch")
        return None


# ---------------------------------------------------------------------------
# Relay node media space and segment occupancy accounting
# ---------------------------------------------------------------------------

@dataclass
class Occupancy:
    segment_id: str
    node: str
    route: str
    kind: str                 # 'payload' | 'signature' | 'business-package'
    ranges: list[tuple[int, int]]
    bytes_used: int
    slots: int
    at: int
    from_node: str | None = None
    released: bool = False


class NodeStorage:
    """Persistent relay media with slots and byte capacity.

    Before a station pass the medium may need reclamation; after accepting a
    transferred segment the receiver issues an occupancy receipt explaining
    exactly what the segment occupies, which is the condition for the sender
    to release its copy for the next real incoming material.
    """

    def __init__(self, node_id: str, capacity_B: int, slots: int = 1):
        self.node_id = node_id
        self.capacity_B = capacity_B
        self.slots_total = slots
        self.occupancies: dict[str, Occupancy] = {}
        self.receipts: list[dict] = []

    @property
    def used_bytes(self) -> int:
        return sum(o.bytes_used for o in self.occupancies.values() if not o.released)

    @property
    def used_slots(self) -> int:
        return sum(o.slots for o in self.occupancies.values() if not o.released)

    def free_bytes(self) -> int:
        return self.capacity_B - self.used_bytes

    def can_fit(self, nbytes: int, slots: int = 1) -> bool:
        return (self.used_bytes + nbytes <= self.capacity_B and
                self.used_slots + slots <= self.slots_total)

    def accept_segment(self, segment_id: str, *, route: str, kind: str,
                       ranges: list[tuple[int, int]], at: int,
                       from_node: str | None = None,
                       slots: int = 1) -> dict:
        nbytes = sum(e - s for s, e in ranges)
        if not self.can_fit(nbytes, slots):
            raise StorageFull(
                f"{self.node_id}: cannot accept {segment_id} ({nbytes} B, "
                f"{slots} slot); free={self.free_bytes()} B slots="
                f"{self.slots_total - self.used_slots}")
        occ = Occupancy(segment_id=segment_id, node=self.node_id, route=route,
                        kind=kind, ranges=list(ranges), bytes_used=nbytes,
                        slots=slots, at=at, from_node=from_node)
        self.occupancies[segment_id] = occ
        receipt = {
            "occupancy_receipt": True,
            "segment_id": segment_id,
            "receiver_node": self.node_id,
            "sender_node": from_node,
            "route": route,
            "kind": kind,
            "ranges": [list(r) for r in ranges],
            "occupied_bytes": nbytes,
            "occupied_slots": slots,
            "media": "persistent payload store" if kind == "payload"
                     else "business signature store",
            "at": at,
            "free_bytes_after": self.free_bytes(),
            "slots_free_after": self.slots_total - self.used_slots,
        }
        self.receipts.append(receipt)
        return receipt

    def release(self, segment_id: str, *, acknowledged_by_receipt: bool = True) -> int:
        occ = self.occupancies.get(segment_id)
        if occ is None:
            raise KeyError(f"unknown segment {segment_id}")
        if not acknowledged_by_receipt:
            raise PermissionError("release requires the receiver occupancy receipt")
        occ.released = True
        return occ.bytes_used

    def evict_verified(self, route: str) -> list[str]:
        """Reclaim media for packages already fully verified and handed over."""
        freed = []
        for seg_id, occ in self.occupancies.items():
            if occ.route == route and not occ.released:
                occ.released = True
                freed.append(seg_id)
        return freed


class StorageFull(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Fleet contacts and next-route planning
# ---------------------------------------------------------------------------

@dataclass
class CaseStatus:
    case: str
    site: str
    batch: str
    authorized_qty: int
    package_route: str
    package_verified: bool
    qualification_ready_at: int | None
    qualification_valid_until: int | None
    delivered: list[str] = field(default_factory=list)
    received: list[str] = field(default_factory=list)
    reserved: list[str] = field(default_factory=list)
    returned: list[str] = field(default_factory=list)
    mismatch: list[dict] = field(default_factory=list)
    inspection: list[str] = field(default_factory=list)
    manifest_backed_qty: int = 0
    note: str = ""

    def honorable_now(self) -> int:
        """Units of the authorized package still open for this counter.

        ``delivered`` lists units whose delivery obligation under the case
        already has a valid hand-over receipt (including a corrected real
        receipt).  Returns are a *separate reverse pool*: they do not reopen
        the original case quota, and ward-reserved units stay on the original
        order.  Manifest-backed units count when the signed package and the
        warehouse dispatch credential back them.
        """
        if not self.package_verified:
            return 0
        return max(0, self.authorized_qty - len(self.delivered))


@dataclass
class RouteLeg:
    leg_id: str
    vehicle: str
    contact_id: str
    from_site: str
    to_site: str
    window: tuple[int, int]
    goodput_Bps: int
    custody_limit_B: int
    bundles: list[dict]
    state: str = "planned"  # completed | executed | planned
    note: str = ""

    def transfer_budget_B(self) -> int:
        return self.goodput_Bps * max(0, self.window[1] - self.window[0])

    def bundle_bytes(self) -> int:
        return sum(int(b.get("bytes", 0)) + int(b.get("sig_bytes", 0))
                   for b in self.bundles)

    def fits(self) -> tuple[bool, list[str]]:
        problems = []
        total = self.bundle_bytes()
        if total > self.custody_limit_B:
            problems.append(f"bundle {total} B > custody limit {self.custody_limit_B} B")
        if total > self.transfer_budget_B():
            problems.append(
                f"bundle {total} B > window goodput budget "
                f"{self.transfer_budget_B()} B")
        for bundle in self.bundles:
            if bundle.get("store_bytes") and \
                    bundle["store_bytes"] > self.custody_limit_B:
                problems.append("single bundle exceeds custody limit")
        return (not problems), problems


class FleetPlanner:
    def __init__(self, world):
        self.world = world
        self.contacts = {c["id"]: c for c in world.contacts["contact"]}
        self.second_carriers = {c["contact"]: c
                                for c in world.road_side.get("second_carriers", [])}
        self.route_changes = world.road_side.get("route_changes", [])

    def contact(self, contact_id: str) -> dict | None:
        return self.contacts.get(contact_id) or self.second_carriers.get(contact_id)

    def build_plan(self, case_statuses: list[CaseStatus],
                   legs: list[RouteLeg], now: int) -> dict:
        share_rows = []
        inspection_boxes: list[dict] = []
        for cs in case_statuses:
            share_rows.append({
                "case": cs.case, "site": cs.site, "batch": cs.batch,
                "authorized_qty": cs.authorized_qty,
                "package_route": cs.package_route,
                "package_verified": cs.package_verified,
                "qualification_ready_at": cs.qualification_ready_at,
                "qualification_valid_until": cs.qualification_valid_until,
                "delivered": cs.delivered,
                "received_at_counter": cs.received,
                "ward_reserved": cs.reserved,
                "returned_to_chain": cs.returned,
                "mismatch_reports": cs.mismatch,
                "needs_field_inspection": cs.inspection,
                "manifest_backed_qty": cs.manifest_backed_qty,
                "honorable_remainder": cs.honorable_now(),
                "note": cs.note,
            })
            for ref in cs.inspection:
                inspection_boxes.append({"case": cs.case, "ref": ref})
            for mm in cs.mismatch:
                inspection_boxes.append({"case": cs.case,
                                         "ref": mm.get("article") or mm.get("batch"),
                                         "reason": mm.get("reason")})

        leg_rows = []
        for leg in legs:
            ok, problems = leg.fits()
            leg_rows.append({
                "leg_id": leg.leg_id, "vehicle": leg.vehicle,
                "contact": leg.contact_id, "from": leg.from_site,
                "to": leg.to_site, "window": list(leg.window),
                "goodput_Bps": leg.goodput_Bps,
                "custody_limit_B": leg.custody_limit_B,
                "bundles": leg.bundles, "total_bytes": leg.bundle_bytes(),
                "transfer_budget_B": leg.transfer_budget_B(),
                "capacity_ok": ok, "problems": problems,
                "state": leg.state, "note": leg.note,
            })

        # Route-change discipline: a contact report from another vehicle can
        # never fill a segment owned by a different vehicle's actual events.
        ownership_notes = []
        for change in self.route_changes:
            ownership_notes.append({
                "vehicle": change["truck"], "leave_at": change["leave_at"],
                "old_next": change["old_next"], "new_next": change["new_next"],
                "may_traverse": change["may_traverse"],
                "rule": "segment ownership follows that vehicle's own "
                        "arrival/handshake/disconnect reports",
            })

        return {
            "generated_at_server_s": now,
            "principle": "plan from legal verified incoming material only; "
                         "per-counter honorable shares; mark boxes for field check",
            "shares": share_rows,
            "legs": leg_rows,
            "route_changes": ownership_notes,
            "inspection_boxes": inspection_boxes,
            "cross_point_rules": [
                "late partial ranges never release an old relay's pending duty",
                "same-name different-spec batches are traced by actual batch",
                "a counter releases only components with clear field correspondence",
                "meeting-interval gaps are not re-issuable share",
                "two legal methods at one point both resolve against real item location",
            ],
        }
