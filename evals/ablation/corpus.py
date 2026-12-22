"""Versioned multi-domain technical evaluation corpus for RAG retrieval ablation.

Covers 4 regulated/enterprise technical domains with 48 passages and 24 queries partitioned
evenly into 3 diagnostic retrieval slices:
1. ``exact_identifier`` (8 queries): rare error codes, hardware registers, compliance IDs, and
   runbook tokens surrounded by sibling passages in the same domain.
2. ``conceptual_paraphrase`` (8 queries): natural-language architectural/operational questions
   using vocabulary disjoint from the canonical technical terminology in the gold passage.
3. ``adversarial_distractor`` (8 queries): relational/causal questions paired with keyword-heavy
   deprecation notices, inverted failure modes, or scope exclusions that crowd bi-encoder / BM25
   top ranks until cross-encoder attention scores full query-passage semantics.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

ABLATION_CORPUS_VERSION = "sentinel-ablation-v1.0"

QueryCategory = Literal[
    "exact_identifier",
    "conceptual_paraphrase",
    "adversarial_distractor",
]


@dataclass(frozen=True, slots=True)
class AblationPassage:
    """Single child-sized technical passage indexed into the ablation evaluation store."""

    passage_id: str
    domain: str
    document_key: str
    document_title: str
    section_path: tuple[str, ...]
    page_no: int
    text: str


@dataclass(frozen=True, slots=True)
class AblationQuery:
    """Evaluation query with graded ground-truth passage relevance (grade >= 1 is relevant)."""

    query_id: str
    category: QueryCategory
    domain: str
    query_text: str
    relevance_grades: tuple[tuple[str, int], ...]

    @property
    def relevant_passage_ids(self) -> frozenset[str]:
        """Set of all passage IDs with positive relevance grade."""
        return frozenset(pid for pid, grade in self.relevance_grades if grade > 0)

    def grades_dict(self) -> dict[str, int]:
        """Mapping from passage_id to integer relevance grade."""
        return dict(self.relevance_grades)


_PASSAGES: tuple[AblationPassage, ...] = (
    # =========================================================================
    # Domain 1: Distributed Databases & Storage Reliability (DB)
    # =========================================================================
    AblationPassage(
        passage_id="PS-DB-01",
        domain="distributed_storage",
        document_key="DOC-DB-RUNBOOK",
        document_title="PostgreSQL & Multiplexing Proxy Incident Runbook",
        section_path=("1. Transaction Fault Codes", "1.1 Serialization & Snapshot Faults"),
        page_no=2,
        text=(
            "Diagnostic fault ERR-PG-XACT-4409 triggers when a read-committed worker attempts to "
            "promote a subtransaction savepoint after a backend cancel signal interrupts WAL flush "
            "confirmation. Operators must drain affected PgBouncer pools and verify pg_stat_wal "
            "sync latency falls below 3.5 ms before re-enabling write traffic."
        ),
    ),
    AblationPassage(
        passage_id="PS-DB-02",
        domain="distributed_storage",
        document_key="DOC-DB-RUNBOOK",
        document_title="PostgreSQL & Multiplexing Proxy Incident Runbook",
        section_path=("1. Transaction Fault Codes", "1.2 Advisory Lock Starvation"),
        page_no=3,
        text=(
            "Diagnostic fault ERR-PG-XACT-4412 triggers when concurrent ingestion workers queue "
            "behind a session-level advisory lock for longer than lock_timeout (4000 ms). "
            "Remediation requires terminating the idle blocker pid in pg_stat_activity and "
            "converting callers to transaction-scoped pg_advisory_xact_lock."
        ),
    ),
    AblationPassage(
        passage_id="PS-DB-03",
        domain="distributed_storage",
        document_key="DOC-DB-RUNBOOK",
        document_title="PostgreSQL & Multiplexing Proxy Incident Runbook",
        section_path=("2. Vector Storage Operations", "2.1 Tiered Segment Compaction"),
        page_no=6,
        text=(
            "Telemetry event QDR-SHARD-EPOCH-8820 indicates a payload-indexed multitenant segment "
            "aborted background optimizer merge because disk free watermark dropped under 12 GiB "
            "on NVMe volume /var/lib/qdrant. Expand the persistent volume claim and trigger "
            "PUT /collections/{name}/cluster recover to resume HNSW payload index builds."
        ),
    ),
    AblationPassage(
        passage_id="PS-DB-04",
        domain="distributed_storage",
        document_key="DOC-DB-RUNBOOK",
        document_title="PostgreSQL & Multiplexing Proxy Incident Runbook",
        section_path=("2. Vector Storage Operations", "2.2 Raft Consensus Snapshot Lag"),
        page_no=7,
        text=(
            "Telemetry event QDR-SHARD-EPOCH-8835 indicates a follower peer fell behind the leader "
            "WAL ring buffer during snapshot transfer across availability zones. Throttle bulk "
            "upsert concurrency to 32 points per batch until peer catch-up completes."
        ),
    ),
    AblationPassage(
        passage_id="PS-DB-05",
        domain="distributed_storage",
        document_key="DOC-DB-ARCH",
        document_title="Multi-Tenant Storage Architecture Specification",
        section_path=("3. Multiplexing Safety", "3.1 Ephemeral Principal Binding"),
        page_no=4,
        text=(
            "Transaction-scoped session isolation under middlebox multiplexing binds ephemeral "
            "principal attributes exclusively inside explicit BEGIN and COMMIT delimiters via "
            "set_config(..., is_local=true), guaranteeing server socket recycling never retains "
            "prior organizational identity across interleaved traffic."
        ),
    ),
    AblationPassage(
        passage_id="PS-DB-06",
        domain="distributed_storage",
        document_key="DOC-DB-ARCH",
        document_title="Multi-Tenant Storage Architecture Specification",
        section_path=("3. Multiplexing Safety", "3.2 Prepared Plan Cache Collisions"),
        page_no=5,
        text=(
            "Protocol-level unnamed statement execution disables client and server plan caching "
            "whenever multiplexed backend processes rotate per transaction, eliminating duplicate "
            "prepared-statement identifier faults across heterogeneous microservices."
        ),
    ),
    AblationPassage(
        passage_id="PS-DB-07",
        domain="distributed_storage",
        document_key="DOC-DB-ARCH",
        document_title="Multi-Tenant Storage Architecture Specification",
        section_path=("4. Timeout Governance", "4.1 Statement Execution Guardrail"),
        page_no=8,
        text=(
            "PostgreSQL timeout governance: statement_timeout aborts individual long-running "
            "analytical SQL queries that actively burn CPU cycles for more than 15 seconds, "
            "whereas statement_timeout never fires while an open transaction sits idle waiting "
            "between SQL commands."
        ),
    ),
    AblationPassage(
        passage_id="PS-DB-08",
        domain="distributed_storage",
        document_key="DOC-DB-ARCH",
        document_title="Multi-Tenant Storage Architecture Specification",
        section_path=("4. Timeout Governance", "4.2 Uncommitted Checkout Reclamation"),
        page_no=9,
        text=(
            "Role parameter idle_in_transaction_session_timeout = '15s' reclaims uncommitted "
            "sessions paused between client statements so abandoned row locks release backend "
            "pool slots automatically."
        ),
    ),
    AblationPassage(
        passage_id="PS-DB-09",
        domain="distributed_storage",
        document_key="DOC-DB-ARCH",
        document_title="Multi-Tenant Storage Architecture Specification",
        section_path=("5. Schema Integrity", "5.1 Single-Column Foreign Key Oracle"),
        page_no=11,
        text=(
            "Child tables referencing a parent UUID through a single-column foreign key allow "
            "referential integrity checks to cross tenant boundaries and leak record existence "
            "even when row-level security is enabled."
        ),
    ),
    AblationPassage(
        passage_id="PS-DB-10",
        domain="distributed_storage",
        document_key="DOC-DB-ARCH",
        document_title="Multi-Tenant Storage Architecture Specification",
        section_path=("5. Schema Integrity", "5.2 Partitioned Referential Constraints"),
        page_no=12,
        text=(
            "Every relational child record enforces composite (tenant_id, id) primary and "
            "foreign keys paired with FORCE ROW LEVEL SECURITY."
        ),
    ),
    AblationPassage(
        passage_id="PS-DB-11",
        domain="distributed_storage",
        document_key="DOC-DB-ARCH",
        document_title="Multi-Tenant Storage Architecture Specification",
        section_path=("6. Connection Telemetry", "6.1 Client Pool Metrics"),
        page_no=13,
        text=(
            "Customer dashboard widgets sample connection pool queue depth every ten seconds to "
            "alert operators before request latency breaches interactive service objectives."
        ),
    ),
    AblationPassage(
        passage_id="PS-DB-12",
        domain="distributed_storage",
        document_key="DOC-DB-ARCH",
        document_title="Multi-Tenant Storage Architecture Specification",
        section_path=("6. Connection Telemetry", "6.2 Backup WAL Archiving"),
        page_no=14,
        text=(
            "Continuous point-in-time recovery streams compressed write-ahead log segments to "
            "immutable object storage buckets with thirty-day retention locks."
        ),
    ),
    # =========================================================================
    # Domain 2: Cloud Cryptography, Identity & Authorization (SEC)
    # =========================================================================
    AblationPassage(
        passage_id="PS-SEC-01",
        domain="security_cryptography",
        document_key="DOC-SEC-KMS",
        document_title="Hardware Security Module & Envelope Encryption Standard",
        section_path=("1. HSM Fault Registry", "1.1 Quorum Re-Key Alerts"),
        page_no=2,
        text=(
            "Hardware alarm KMS-HSM-FIPS-9914B fires when an M-of-N smartcard custodian quorum "
            "presents a stale key-wrapping certificate during annual root KEK rotation on "
            "partition slot 0x04. Halt envelope re-encryption jobs and re-issue a fresh PKCS#11 "
            "attestation challenge from the offline root authority."
        ),
    ),
    AblationPassage(
        passage_id="PS-SEC-02",
        domain="security_cryptography",
        document_key="DOC-SEC-KMS",
        document_title="Hardware Security Module & Envelope Encryption Standard",
        section_path=("1. HSM Fault Registry", "1.2 Tamper Mesh Voltage Drift"),
        page_no=3,
        text=(
            "Hardware alarm KMS-HSM-FIPS-9902A fires when battery-backed tamper mesh voltage "
            "drifts below 2.75 V inside the appliance chassis, triggering automatic zeroization "
            "countdown unless redundant PSU rail B is restored within 300 seconds."
        ),
    ),
    AblationPassage(
        passage_id="PS-SEC-03",
        domain="security_cryptography",
        document_key="DOC-SEC-AUTHZ",
        document_title="Zero-Trust ReBAC & Gateway Transport Controls",
        section_path=("2. Transport Flags", "2.1 Stapled Revocation Gate"),
        page_no=4,
        text=(
            "Runtime flag ENV_TLS_OCSP_STRICT_V3 mandates stapled certificate revocation proofs "
            "with a maximum responder age of 3600 seconds on all mutual-TLS service mesh "
            "ingresses, rejecting handshakes with soft-fail disabled."
        ),
    ),
    AblationPassage(
        passage_id="PS-SEC-04",
        domain="security_cryptography",
        document_key="DOC-SEC-AUTHZ",
        document_title="Zero-Trust ReBAC & Gateway Transport Controls",
        section_path=("2. Transport Flags", "2.2 Cipher Suite Pinning"),
        page_no=5,
        text=(
            "Runtime flag ENV_TLS_CIPHER_AEAD_V2 restricts TLS 1.3 negotiation strictly to "
            "TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256 across external ingress "
            "load balancers."
        ),
    ),
    AblationPassage(
        passage_id="PS-SEC-05",
        domain="security_cryptography",
        document_key="DOC-SEC-KMS",
        document_title="Hardware Security Module & Envelope Encryption Standard",
        section_path=("3. Cryptographic Erasure", "3.1 Ciphertext Row Binding"),
        page_no=6,
        text=(
            "Authenticated symmetric encryption binds immutable primary coordinates into "
            "Additional Authenticated Data (AAD) alongside per-organization HKDF-SHA256 subkeys, "
            " causing byte-transplanted ciphertexts copied into sibling rows to fail GCM tag "
            "verification deterministically."
        ),
    ),
    AblationPassage(
        passage_id="PS-SEC-06",
        domain="security_cryptography",
        document_key="DOC-SEC-AUTHZ",
        document_title="Zero-Trust ReBAC & Gateway Transport Controls",
        section_path=("3. Prompt Defenses", "3.1 Provenance Boundary Marking"),
        page_no=7,
        text=(
            "Untrusted evidence passages undergo non-spoofable Unicode token interleaving inside "
            "cryptographically random per-invocation XML delimiters so generative decoders "
            "distinguish retrieved corpus data from system governance directives."
        ),
    ),
    AblationPassage(
        passage_id="PS-SEC-07",
        domain="security_cryptography",
        document_key="DOC-SEC-AUTHZ",
        document_title="Zero-Trust ReBAC & Gateway Transport Controls",
        section_path=("4. Semantic Cache Invalidation", "4.1 Rejected Asynchronous Eviction"),
        page_no=9,
        text=(
            "Asynchronous semantic cache invalidation via webhook listeners or short Redis TTL "
            "windows after an OpenFGA viewer permission is revoked leaves a stale authorization "
            "gap and is prohibited in production."
        ),
    ),
    AblationPassage(
        passage_id="PS-SEC-08",
        domain="security_cryptography",
        document_key="DOC-SEC-AUTHZ",
        document_title="Zero-Trust ReBAC & Gateway Transport Controls",
        section_path=("4. Semantic Cache Invalidation", "4.2 Live Scope Digest Tagging"),
        page_no=10,
        text=(
            "RediSearch lookups compute a synchronous SHA-256 @acl_scope_hash over live "
            "(document_id, active_version_id) pairs and match it as an exact case-sensitive TAG "
            "filter so access changes take effect in 0 ms."
        ),
    ),
    AblationPassage(
        passage_id="PS-SEC-09",
        domain="security_cryptography",
        document_key="DOC-SEC-AUTHZ",
        document_title="Zero-Trust ReBAC & Gateway Transport Controls",
        section_path=("5. Reranker Authorization Order", "5.1 Late Filtering Side Channel"),
        page_no=11,
        text=(
            "Executing OpenFGA BatchCheck after PostgreSQL text hydration and cross-encoder "
            "reranking lets forbidden passages displace permitted results from top-N cutoffs "
            "and leaks latency side channels."
        ),
    ),
    AblationPassage(
        passage_id="PS-SEC-10",
        domain="security_cryptography",
        document_key="DOC-SEC-AUTHZ",
        document_title="Zero-Trust ReBAC & Gateway Transport Controls",
        section_path=("5. Reranker Authorization Order", "5.2 Pre-Hydration Metadata Gate"),
        page_no=12,
        text=(
            "Candidate document IDs returned by Qdrant RRF pass through OpenFGA BatchCheck first; "
            "only permitted IDs proceed to FORCE RLS chunk fetching and ONNX scoring."
        ),
    ),
    AblationPassage(
        passage_id="PS-SEC-11",
        domain="security_cryptography",
        document_key="DOC-SEC-KMS",
        document_title="Hardware Security Module & Envelope Encryption Standard",
        section_path=("4. Audit Retention", "4.1 Security Token Rotation"),
        page_no=13,
        text=(
            "Short-lived bearer credentials expire after fifteen minutes and forbid browser "
            "persistent storage to limit replay exposure following workstation compromise."
        ),
    ),
    AblationPassage(
        passage_id="PS-SEC-12",
        domain="security_cryptography",
        document_key="DOC-SEC-KMS",
        document_title="Hardware Security Module & Envelope Encryption Standard",
        section_path=("4. Audit Retention", "4.2 Tamper-Evident Ledger"),
        page_no=14,
        text=(
            "Append-only compliance audit tables grant INSERT and SELECT privileges without "
            "UPDATE or DELETE permissions to runtime database principals."
        ),
    ),
    # =========================================================================
    # Domain 3: Aerospace Avionics, Guidance & Propulsion Telemetry (AERO)
    # =========================================================================
    AblationPassage(
        passage_id="PS-AERO-01",
        domain="aerospace_avionics",
        document_key="DOC-AERO-BUS",
        document_title="Flight Computer Bus & Propulsion Telemetry Manual",
        section_path=("1. Avionics Bus Faults", "1.1 MIL-STD-1553 Frame Errors"),
        page_no=2,
        text=(
            "Bus anomaly code TLM-BUS-1553-CRC17 signals parity inversion on redundant Manchester "
            "biphase coupler B serving the thrust-vector electromechanical actuator. Flight "
            "software isolates remote terminal 14 within two minor frames (2.5 ms) and fails "
            "over to optical ring bus C."
        ),
    ),
    AblationPassage(
        passage_id="PS-AERO-02",
        domain="aerospace_avionics",
        document_key="DOC-AERO-BUS",
        document_title="Flight Computer Bus & Propulsion Telemetry Manual",
        section_path=("1. Avionics Bus Faults", "1.2 SpaceWire Link Disconnect"),
        page_no=3,
        text=(
            "Bus anomaly code TLM-BUS-1553-SYNC08 signals command-word sync pulse dropout on "
            "star-tracker multiplexer A during high-vibration staging transients, triggering "
            "inertial gyro coasting for up to 400 milliseconds."
        ),
    ),
    AblationPassage(
        passage_id="PS-AERO-03",
        domain="aerospace_avionics",
        document_key="DOC-AERO-PROP",
        document_title="Cryogenic Upper-Stage Valve & Turbopump Qualification",
        section_path=("2. Valve Hardware", "2.1 Cryogenic Bleed Assembly"),
        page_no=5,
        text=(
            "Component part VLV-CRYO-LH2-309F specifies an Inconel-718 bellows solenoid bleed "
            "valve rated for 20.2 Kelvin liquid hydrogen service at 285 bar proof pressure with "
            "helium leak tightness below 1.0e-7 scc/sec."
        ),
    ),
    AblationPassage(
        passage_id="PS-AERO-04",
        domain="aerospace_avionics",
        document_key="DOC-AERO-PROP",
        document_title="Cryogenic Upper-Stage Valve & Turbopump Qualification",
        section_path=("2. Valve Hardware", "2.2 Oxidizer Preburner Check Valve"),
        page_no=6,
        text=(
            "Component part VLV-CRYO-LOX-312B specifies a Monel-K500 poppet check valve rated for "
            "90.2 Kelvin liquid oxygen main-stage preburner isolation at 340 bar peak transient."
        ),
    ),
    AblationPassage(
        passage_id="PS-AERO-05",
        domain="aerospace_avionics",
        document_key="DOC-AERO-BUS",
        document_title="Flight Computer Bus & Propulsion Telemetry Manual",
        section_path=("3. Radiation Fault Tolerance", "3.1 Lockstep Quorum Recovery"),
        page_no=8,
        text=(
            "Triple-modular redundant RISC-V flight processors execute deterministic bit-identical "
            "control cycles through hardware majority voters, masking cosmic-ray single-event "
            "upsets and scrubbing corrupted SRAM banks without guidance loop interruption."
        ),
    ),
    AblationPassage(
        passage_id="PS-AERO-06",
        domain="aerospace_avionics",
        document_key="DOC-AERO-PROP",
        document_title="Cryogenic Upper-Stage Valve & Turbopump Qualification",
        section_path=("3. Thermal Management", "3.1 Active Zero-Boil-Off Cooling"),
        page_no=9,
        text=(
            "Closed-cycle two-stage pulse-tube cryocoolers coupled to multi-layer aluminized "
            "Mylar radiation shields intercept parasitic orbital heat flux so propellant tanks "
            "eliminate gaseous venting across multi-month deep-space coast phases."
        ),
    ),
    AblationPassage(
        passage_id="PS-AERO-07",
        domain="aerospace_avionics",
        document_key="DOC-AERO-PROP",
        document_title="Cryogenic Upper-Stage Valve & Turbopump Qualification",
        section_path=("4. Turbopump Abort Logic", "4.1 Chilldown Cavitation Transient"),
        page_no=11,
        text=(
            "When Stage-2 oxygen turbopump cavitation exceeds 310 bar during the 450-millisecond "
            "engine chilldown startup window prior to T-0.75s, abort logic inhibits cutoff to "
            "ride through two-phase slug flow."
        ),
    ),
    AblationPassage(
        passage_id="PS-AERO-08",
        domain="aerospace_avionics",
        document_key="DOC-AERO-PROP",
        document_title="Cryogenic Upper-Stage Valve & Turbopump Qualification",
        section_path=("4. Turbopump Abort Logic", "4.2 Mainstage Protection Trip"),
        page_no=12,
        text=(
            "After T+0.5s at nominal chamber thrust, three consecutive 2-ms inlet delta-P "
            "readings above limit close the pneumatic oxidizer supply valve and command engine "
            "cutoff."
        ),
    ),
    AblationPassage(
        passage_id="PS-AERO-09",
        domain="aerospace_avionics",
        document_key="DOC-AERO-BUS",
        document_title="Flight Computer Bus & Propulsion Telemetry Manual",
        section_path=("5. Range Safety", "5.1 Retired UHF Destruct Uplink"),
        page_no=13,
        text=(
            "Ground-commanded UHF destruct receivers historically served as the orbital launch "
            "range safety mechanism, but 350-millisecond operator uplink latency violates modern "
            "coastal corridor rules."
        ),
    ),
    AblationPassage(
        passage_id="PS-AERO-10",
        domain="aerospace_avionics",
        document_key="DOC-AERO-BUS",
        document_title="Flight Computer Bus & Propulsion Telemetry Manual",
        section_path=("5. Range Safety", "5.2 Onboard Corridor Enforcement"),
        page_no=14,
        text=(
            "Dual-redundant onboard AFTS computers enforce GPS/INS trajectory boundaries within "
            "an 8.0-millisecond closed-loop termination budget."
        ),
    ),
    AblationPassage(
        passage_id="PS-AERO-11",
        domain="aerospace_avionics",
        document_key="DOC-AERO-BUS",
        document_title="Flight Computer Bus & Propulsion Telemetry Manual",
        section_path=("6. Recovery", "6.1 Booster Cold-Gas Thrusters"),
        page_no=15,
        text=(
            "Nitrogen cold-gas reaction control thrusters orient the first-stage booster prior "
            "to atmospheric entry burn ignition."
        ),
    ),
    AblationPassage(
        passage_id="PS-AERO-12",
        domain="aerospace_avionics",
        document_key="DOC-AERO-PROP",
        document_title="Cryogenic Upper-Stage Valve & Turbopump Qualification",
        section_path=("6. Fairing", "6.1 Acoustic Blanket Qualification"),
        page_no=16,
        text=(
            "Payload fairing acoustic blankets attenuate liftoff sound pressure levels below "
            "spacecraft structural qualification limits."
        ),
    ),
    # =========================================================================
    # Domain 4: Biopharma GxP Manufacturing, LIMS & Clinical Quality (BIO)
    # =========================================================================
    AblationPassage(
        passage_id="PS-BIO-01",
        domain="biopharma_gxp",
        document_key="DOC-BIO-SOP",
        document_title="GMP Bioreactor & Chromatography Quality Deviation SOP",
        section_path=("1. Deviation Procedures", "1.1 Endotoxin Excursion CAPA"),
        page_no=2,
        text=(
            "Quality procedure SOP-QA-CAPA-7731 governs out-of-specification Limulus Amebocyte "
            "Lysate endotoxin excursions exceeding 0.25 EU/mL in final ultrafiltration retentate. "
            "Quality Assurance must quarantine the bulk drug substance lot in LIMS within 2 hours "
            "and initiate 21 CFR Part 11 signed root-cause membrane integrity testing."
        ),
    ),
    AblationPassage(
        passage_id="PS-BIO-02",
        domain="biopharma_gxp",
        document_key="DOC-BIO-SOP",
        document_title="GMP Bioreactor & Chromatography Quality Deviation SOP",
        section_path=("1. Deviation Procedures", "1.2 Bioreactor Dissolved Oxygen Drift"),
        page_no=3,
        text=(
            "Quality procedure SOP-QA-CAPA-7748 governs fed-batch bioreactor dissolved oxygen "
            "excursions below 18% saturation for longer than 15 minutes during exponential CHO "
            "cell growth, requiring supplemental sparger calibration verification."
        ),
    ),
    AblationPassage(
        passage_id="PS-BIO-03",
        domain="biopharma_gxp",
        document_key="DOC-BIO-SOP",
        document_title="GMP Bioreactor & Chromatography Quality Deviation SOP",
        section_path=("2. Chromatography Batch Records", "2.1 Protein A Resin Fouling"),
        page_no=5,
        text=(
            "Batch deviation record BIO-LOT-CHROM-604X documents column backpressure exceeding "
            "3.8 bar on Protein A affinity skid C-12 during cycle 87, resolved by executing a "
            "0.5 M sodium hydroxide clean-in-place sanitization and retiring the resin pack."
        ),
    ),
    AblationPassage(
        passage_id="PS-BIO-04",
        domain="biopharma_gxp",
        document_key="DOC-BIO-SOP",
        document_title="GMP Bioreactor & Chromatography Quality Deviation SOP",
        section_path=("2. Chromatography Batch Records", "2.2 Viral Filtration Flux Decay"),
        page_no=6,
        text=(
            "Batch deviation record BIO-LOT-CHROM-619Z documents parvovirus nanofilter flux decay "
            "exceeding 45% across buffer flush, triggering pre-filter replacement and post-use "
            "gold-particle integrity verification."
        ),
    ),
    AblationPassage(
        passage_id="PS-BIO-05",
        domain="biopharma_gxp",
        document_key="DOC-BIO-REG",
        document_title="Electronic Batch Records & Cold-Chain Validation Guide",
        section_path=("3. Electronic Signatures", "3.1 Attributable Audit Trails"),
        page_no=7,
        text=(
            "Regulated computerized laboratory workflows enforce ALCOA+ data integrity through "
            "immutable server-timestamped revision histories, biometric or dual-factor operator "
            "re-authentication at disposition sign-off, and mandatory reason-for-change capture."
        ),
    ),
    AblationPassage(
        passage_id="PS-BIO-06",
        domain="biopharma_gxp",
        document_key="DOC-BIO-REG",
        document_title="Electronic Batch Records & Cold-Chain Validation Guide",
        section_path=("3. Cold-Chain Logistics", "3.2 Lyophilized Stability Envelope"),
        page_no=8,
        text=(
            "Freeze-dried monoclonal antibody vials sealed under dry nitrogen headspace preserve "
            "tertiary protein conformation against thermal aggregation during refrigerated "
            "distribution between two and eight degrees Celsius."
        ),
    ),
    AblationPassage(
        passage_id="PS-BIO-07",
        domain="biopharma_gxp",
        document_key="DOC-BIO-REG",
        document_title="Electronic Batch Records & Cold-Chain Validation Guide",
        section_path=("4. Cold-Chain Excursion Rules", "4.1 Bulk mRNA Transit Prohibition"),
        page_no=10,
        text=(
            "A 72-hour room-temperature (25 C) transit excursion is strictly prohibited for "
            "unformulated bulk mRNA lipid-nanoparticle intermediates, which require -60 C dry-ice "
            "containment and immediate quarantine if warmed above -20 C."
        ),
    ),
    AblationPassage(
        passage_id="PS-BIO-08",
        domain="biopharma_gxp",
        document_key="DOC-BIO-REG",
        document_title="Electronic Batch Records & Cold-Chain Validation Guide",
        section_path=("4. Cold-Chain Excursion Rules", "4.2 Commercial Vial Allowance"),
        page_no=11,
        text=(
            "Commercial lots of lyophilized antibody vials tolerate up to three cumulative days "
            "at ambient 25 C provided container closure integrity and residual moisture under "
            "1.5% w/w passed release testing."
        ),
    ),
    AblationPassage(
        passage_id="PS-BIO-09",
        domain="biopharma_gxp",
        document_key="DOC-BIO-SOP",
        document_title="GMP Bioreactor & Chromatography Quality Deviation SOP",
        section_path=("5. Ingestion Safety", "5.1 Prohibited Full-Wipe Connector Sync"),
        page_no=12,
        text=(
            "CIRCUIT BREAKER BLOCK RULE: Automated document connector sync jobs proposing to "
            "delete more than 25% of an active GxP corpus—or dropping an active repository to "
            "zero documents—are unconditionally aborted and logged as security denials rather "
            "than executing tombstones."
        ),
    ),
    AblationPassage(
        passage_id="PS-BIO-10",
        domain="biopharma_gxp",
        document_key="DOC-BIO-SOP",
        document_title="GMP Bioreactor & Chromatography Quality Deviation SOP",
        section_path=("5. Ingestion Safety", "5.2 Authorized GDPR Subject Erasure"),
        page_no=13,
        text=(
            "Verified clinical-trial subject erasure requests purge encrypted PII vault rows via "
            "the locked SECURITY DEFINER routine public.erase_pii_vault_entries while preserving "
            "de-identified batch documents containing deterministic [ENTITY_<hex>] placeholders."
        ),
    ),
    AblationPassage(
        passage_id="PS-BIO-11",
        domain="biopharma_gxp",
        document_key="DOC-BIO-REG",
        document_title="Electronic Batch Records & Cold-Chain Validation Guide",
        section_path=("6. Environmental Monitoring", "6.1 Cleanroom Particle Counters"),
        page_no=14,
        text=(
            "ISO Class 5 aseptic filling isolators sample airborne non-viable particles "
            "continuously using laser optical counters."
        ),
    ),
    AblationPassage(
        passage_id="PS-BIO-12",
        domain="biopharma_gxp",
        document_key="DOC-BIO-REG",
        document_title="Electronic Batch Records & Cold-Chain Validation Guide",
        section_path=("6. Environmental Monitoring", "6.2 Calibration Metrology"),
        page_no=15,
        text=(
            "NIST-traceable platinum resistance thermometers undergo semi-annual three-point "
            "bath calibration checks."
        ),
    ),
)


_QUERIES: tuple[AblationQuery, ...] = (
    # =========================================================================
    # Slice 1: Exact Identifier / Codeword Queries (8 queries)
    # =========================================================================
    AblationQuery(
        query_id="Q-ID-01",
        category="exact_identifier",
        domain="distributed_storage",
        query_text="ERR-PG-XACT-4409 remediation steps",
        relevance_grades=(("PS-DB-01", 2),),
    ),
    AblationQuery(
        query_id="Q-ID-02",
        category="exact_identifier",
        domain="distributed_storage",
        query_text="QDR-SHARD-EPOCH-8820 recovery procedure",
        relevance_grades=(("PS-DB-03", 2),),
    ),
    AblationQuery(
        query_id="Q-ID-03",
        category="exact_identifier",
        domain="security_cryptography",
        query_text="KMS-HSM-FIPS-9914B alarm response",
        relevance_grades=(("PS-SEC-01", 2),),
    ),
    AblationQuery(
        query_id="Q-ID-04",
        category="exact_identifier",
        domain="security_cryptography",
        query_text="ENV_TLS_OCSP_STRICT_V3 configuration behavior",
        relevance_grades=(("PS-SEC-03", 2),),
    ),
    AblationQuery(
        query_id="Q-ID-05",
        category="exact_identifier",
        domain="aerospace_avionics",
        query_text="TLM-BUS-1553-CRC17 fault failover",
        relevance_grades=(("PS-AERO-01", 2),),
    ),
    AblationQuery(
        query_id="Q-ID-06",
        category="exact_identifier",
        domain="aerospace_avionics",
        query_text="VLV-CRYO-LH2-309F pressure and temperature rating",
        relevance_grades=(("PS-AERO-03", 2),),
    ),
    AblationQuery(
        query_id="Q-ID-07",
        category="exact_identifier",
        domain="biopharma_gxp",
        query_text="SOP-QA-CAPA-7731 quarantine deadline",
        relevance_grades=(("PS-BIO-01", 2),),
    ),
    AblationQuery(
        query_id="Q-ID-08",
        category="exact_identifier",
        domain="biopharma_gxp",
        query_text="BIO-LOT-CHROM-604X sanitization action",
        relevance_grades=(("PS-BIO-03", 2),),
    ),
    # =========================================================================
    # Slice 2: Conceptual Paraphrase Queries (zero rare-keyword overlap) (8 queries)
    # =========================================================================
    AblationQuery(
        query_id="Q-CON-01",
        category="conceptual_paraphrase",
        domain="distributed_storage",
        query_text=(
            "How do we prevent a shared database connection pooler from leaking one customer's "
            "context to the next web request?"
        ),
        relevance_grades=(("PS-DB-05", 2),),
    ),
    AblationQuery(
        query_id="Q-CON-02",
        category="conceptual_paraphrase",
        domain="distributed_storage",
        query_text=(
            "Why do we turn off SQL query statement caching when database connections rotate "
            "between pooled requests?"
        ),
        relevance_grades=(("PS-DB-06", 2),),
    ),
    AblationQuery(
        query_id="Q-CON-03",
        category="conceptual_paraphrase",
        domain="security_cryptography",
        query_text=(
            "What stops an attacker with raw database disk access from copying an encrypted "
            "secret blob into another record to trick the app into decrypting it?"
        ),
        relevance_grades=(("PS-SEC-05", 2),),
    ),
    AblationQuery(
        query_id="Q-CON-04",
        category="conceptual_paraphrase",
        domain="security_cryptography",
        query_text=(
            "How does the synthesis prompt mark retrieved document snippets so the language model "
            "cannot be hijacked by hidden instructions inside external files?"
        ),
        relevance_grades=(("PS-SEC-06", 2),),
    ),
    AblationQuery(
        query_id="Q-CON-05",
        category="conceptual_paraphrase",
        domain="aerospace_avionics",
        query_text=(
            "How do onboard guidance computers survive space radiation bit flips in memory "
            "without rebooting mid-flight?"
        ),
        relevance_grades=(("PS-AERO-05", 2),),
    ),
    AblationQuery(
        query_id="Q-CON-06",
        category="conceptual_paraphrase",
        domain="aerospace_avionics",
        query_text=(
            "How do spacecraft fuel tanks stop super-cold liquid propellants from evaporating "
            "and boiling away during long voyages?"
        ),
        relevance_grades=(("PS-AERO-06", 2),),
    ),
    AblationQuery(
        query_id="Q-CON-07",
        category="conceptual_paraphrase",
        domain="biopharma_gxp",
        query_text=(
            "What digital sign-off and change-log controls prove who modified a pharmaceutical "
            "lab test result and why?"
        ),
        relevance_grades=(("PS-BIO-05", 2),),
    ),
    AblationQuery(
        query_id="Q-CON-08",
        category="conceptual_paraphrase",
        domain="biopharma_gxp",
        query_text=(
            "How are biologic therapeutic proteins stabilized in glass containers so they do not "
            "clump together during chilled shipping?"
        ),
        relevance_grades=(("PS-BIO-06", 2),),
    ),
    # =========================================================================
    # Slice 3: Adversarial Distractor / Relational Precision Queries (8 queries)
    # =========================================================================
    AblationQuery(
        query_id="Q-DIS-01",
        category="adversarial_distractor",
        domain="distributed_storage",
        query_text=(
            "Which PostgreSQL timeout setting must be configured to kill open transactions "
            "stalled waiting on application think-time between SQL commands while holding row "
            "locks?"
        ),
        relevance_grades=(("PS-DB-08", 2),),
    ),
    AblationQuery(
        query_id="Q-DIS-02",
        category="adversarial_distractor",
        domain="distributed_storage",
        query_text=(
            "What foreign key structure is required on child tables so referential integrity "
            "checks remain partitioned within a single tenant boundary?"
        ),
        relevance_grades=(("PS-DB-10", 2),),
    ),
    AblationQuery(
        query_id="Q-DIS-03",
        category="adversarial_distractor",
        domain="security_cryptography",
        query_text=(
            "How does Sentinel RAG achieve zero-millisecond semantic cache invalidation "
            "immediately after an OpenFGA viewer permission is revoked?"
        ),
        relevance_grades=(("PS-SEC-08", 2),),
    ),
    AblationQuery(
        query_id="Q-DIS-04",
        category="adversarial_distractor",
        domain="security_cryptography",
        query_text=(
            "At what exact stage in the retrieval pipeline must OpenFGA BatchCheck execute "
            "relative to PostgreSQL text hydration and cross-encoder reranking?"
        ),
        relevance_grades=(("PS-SEC-10", 2),),
    ),
    AblationQuery(
        query_id="Q-DIS-05",
        category="adversarial_distractor",
        domain="aerospace_avionics",
        query_text=(
            "What action occurs during steady-state mainstage thrust after T+0.5s when Stage-2 "
            "oxygen turbopump cavitation exceeds 310 bar?"
        ),
        relevance_grades=(("PS-AERO-08", 2),),
    ),
    AblationQuery(
        query_id="Q-DIS-06",
        category="adversarial_distractor",
        domain="aerospace_avionics",
        query_text=(
            "What is the primary range safety mechanism and closed-loop abort latency budget "
            "required on orbital launches?"
        ),
        relevance_grades=(("PS-AERO-10", 2),),
    ),
    AblationQuery(
        query_id="Q-DIS-07",
        category="adversarial_distractor",
        domain="biopharma_gxp",
        query_text=(
            "Which product presentation is qualified for a 72-hour room-temperature (25 C) "
            "transit excursion, and what release conditions are required?"
        ),
        relevance_grades=(("PS-BIO-08", 2),),
    ),
    AblationQuery(
        query_id="Q-DIS-08",
        category="adversarial_distractor",
        domain="biopharma_gxp",
        query_text=(
            "How are clinical-trial subject PII erasure requests executed in the database while "
            "keeping de-identified batch documents searchable?"
        ),
        relevance_grades=(("PS-BIO-10", 2),),
    ),
)


def load_ablation_corpus() -> tuple[AblationPassage, ...]:
    """Return the immutable golden passage corpus after verifying uniqueness invariants."""
    seen_ids: set[str] = set()
    for item in _PASSAGES:
        if not item.passage_id or item.passage_id in seen_ids:
            msg = f"Duplicate or empty passage_id in ablation corpus: {item.passage_id!r}."
            raise RuntimeError(msg)
        seen_ids.add(item.passage_id)
    return _PASSAGES


def load_ablation_queries() -> tuple[AblationQuery, ...]:
    """Return the immutable golden query suite verified against corpus passage IDs."""
    corpus_ids = {p.passage_id for p in load_ablation_corpus()}
    seen_qids: set[str] = set()
    for query in _QUERIES:
        if not query.query_id or query.query_id in seen_qids:
            msg = f"Duplicate or empty query_id in ablation suite: {query.query_id!r}."
            raise RuntimeError(msg)
        seen_qids.add(query.query_id)
        if not query.relevant_passage_ids:
            msg = f"Ablation query {query.query_id!r} has no positive relevant_passage_ids."
            raise RuntimeError(msg)
        missing = query.relevant_passage_ids - corpus_ids
        if missing:
            msg = f"Query {query.query_id!r} references unknown passage IDs: {sorted(missing)}."
            raise RuntimeError(msg)
    return _QUERIES
