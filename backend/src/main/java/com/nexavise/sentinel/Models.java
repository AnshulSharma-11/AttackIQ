package com.nexavise.sentinel;

import jakarta.persistence.*;
import java.time.Instant;

// Flat JPA entities (foreign keys are plain Long columns, no lazy relations -> no LazyInitializationException).
// JSON-valued columns are stored as TEXT (…Json fields) and converted with U.json / U.list / U.map.

@Entity @Table(name = "organizations")
class Organization {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(unique = true, nullable = false, length = 120) public String name;
    public Instant createdAt = Instant.now();
}

@Entity @Table(name = "users")
class User {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(nullable = false) public Long orgId;
    @Column(unique = true, nullable = false, length = 254) public String email;
    @Column(nullable = false, length = 120) public String name;
    @Column(nullable = false, length = 100) public String passwordHash;
    @Column(nullable = false, length = 16) public String role = "analyst";   // admin | analyst
    public boolean active = true;
    public Instant createdAt = Instant.now();
    public Instant lastLogin;
}

@Entity @Table(name = "projects", uniqueConstraints = @UniqueConstraint(columnNames = {"org_id", "name"}))
class Project {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(name = "org_id", nullable = false) public Long orgId;
    @Column(nullable = false, length = 120) public String name;
    @Column(length = 1000) public String description = "";
    public Instant createdAt = Instant.now();
}

@Entity @Table(name = "assets", uniqueConstraints = @UniqueConstraint(columnNames = {"project_id", "asset_value"}))
class Asset {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(name = "project_id", nullable = false) public Long projectId;
    @Column(name = "asset_value", nullable = false, length = 300) public String value;
    @Column(nullable = false, length = 16) public String assetType;          // domain | hostname | ip | url
    @Column(length = 253) public String hostname;
    @Column(length = 45) public String ip;
    public int criticality = 3;                                              // 1..5
    @Column(nullable = false, length = 16) public String exposure = "unknown";            // internet | internal | unknown
    @Column(nullable = false, length = 16) public String status = "needs_review";         // active | inactive | needs_review
    @Column(nullable = false, length = 16) public String authorizationStatus = "pending"; // pending | approved | revoked
    @Column(length = 500) public String authorizationNote = "";
    public Long authorizedBy;
    public Instant authorizedAt;
    @Column(columnDefinition = "TEXT") public String dnsInfoJson = "{}";
    public Instant lastSeen;
    public Long createdBy;
    public Instant createdAt = Instant.now();
}

@Entity @Table(name = "asset_services", uniqueConstraints = @UniqueConstraint(columnNames = {"asset_id", "port", "protocol"}))
class AssetSvc {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(name = "asset_id", nullable = false) public Long assetId;
    public int port;
    @Column(length = 8) public String protocol = "tcp";
    @Column(length = 60) public String service;
    @Column(length = 120) public String product;
    @Column(length = 80) public String version;
    @Column(length = 12) public String state = "open";
    @Column(length = 300) public String httpUrl;
    public Integer httpStatus;
    @Column(length = 200) public String httpTitle;
    public Instant lastSeen = Instant.now();
}

@Entity @Table(name = "technologies", uniqueConstraints = @UniqueConstraint(columnNames = {"asset_id", "name"}))
class Technology {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(name = "asset_id", nullable = false) public Long assetId;
    @Column(nullable = false, length = 80) public String name;
    @Column(length = 60) public String version;
    @Column(length = 30) public String source = "http-headers";
}

/** Directed relationship = edge of the attack graph (src can reach / influence dst). */
@Entity @Table(name = "asset_links", uniqueConstraints = @UniqueConstraint(columnNames = {"src_id", "dst_id", "relation"}))
class AssetLink {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(nullable = false) public Long projectId;
    @Column(name = "src_id", nullable = false) public Long srcId;
    @Column(name = "dst_id", nullable = false) public Long dstId;
    @Column(nullable = false, length = 30) public String relation;
    @Column(length = 300) public String note = "";
    public Long createdBy;
}

@Entity @Table(name = "scans")
class Scan {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(nullable = false) public Long projectId;
    @Column(nullable = false, length = 16) public String kind;               // discovery | assessment
    @Column(columnDefinition = "TEXT") public String scannersJson = "[]";
    @Column(nullable = false, length = 16) public String status = "queued"; // queued running completed failed cancelled
    public boolean cancelRequested = false;
    public Long createdBy;
    public Instant createdAt = Instant.now();
    public Instant startedAt;
    public Instant finishedAt;
}

@Entity @Table(name = "scan_jobs")
class ScanJob {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(nullable = false) public Long scanId;
    @Column(nullable = false) public Long assetId;
    @Column(nullable = false, length = 16) public String tool;               // discovery | nmap | nuclei
    @Column(nullable = false, length = 16) public String status = "queued";
    @Column(columnDefinition = "TEXT") public String error;
    public int findingsCreated = 0;
    public int findingsUpdated = 0;
    public Instant startedAt;
    public Instant finishedAt;
}

@Entity @Table(name = "scan_results")
class ScanResult {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(nullable = false) public Long jobId;
    @Column(columnDefinition = "TEXT") public String raw;                    // truncated raw output, kept for audit, never rendered as HTML
    public int parsedCount = 0;
    public Instant createdAt = Instant.now();
}

@Entity @Table(name = "vulnerabilities")
class Vulnerability {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(name = "vkey", unique = true, nullable = false, length = 200) public String vkey;  // e.g. nuclei:CVE-2021-41773
    @Column(nullable = false, length = 300) public String title;
    @Column(nullable = false, length = 12) public String severity;
    public Double cvss;
    @Column(length = 40) public String cve;
    @Column(columnDefinition = "TEXT") public String description = "";
    @Column(columnDefinition = "TEXT") public String remediation = "";
    @Column(columnDefinition = "TEXT") public String refsJson = "[]";
    @Column(columnDefinition = "TEXT") public String tagsJson = "[]";
    public boolean exploitKnown = false;
}

@Entity @Table(name = "findings", uniqueConstraints = @UniqueConstraint(columnNames = {"project_id", "dedup_key"}))
class Finding {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(name = "project_id", nullable = false) public Long projectId;
    @Column(nullable = false) public Long assetId;
    @Column(nullable = false) public Long vulnerabilityId;
    public Long serviceId;
    @Column(name = "dedup_key", nullable = false, length = 64) public String dedupKey;
    @Column(nullable = false, length = 300) public String title;
    @Column(nullable = false, length = 12) public String severity;
    @Column(nullable = false, length = 16) public String status = "open";
    public Long assigneeId;
    @Column(length = 16) public String sourceTool;
    public int occurrences = 1;
    public double riskScore = 0;
    @Column(columnDefinition = "TEXT") public String riskFactorsJson = "[]";
    public Instant firstSeen = Instant.now();
    public Instant lastSeen = Instant.now();
}

@Entity @Table(name = "finding_evidence")
class FindingEvidence {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(nullable = false) public Long findingId;
    @Column(length = 16) public String tool;
    @Column(columnDefinition = "TEXT") public String content;
    public Instant createdAt = Instant.now();
}

@Entity @Table(name = "finding_status_history")
class FindingStatusHistory {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(nullable = false) public Long findingId;
    @Column(length = 16) public String oldStatus;
    @Column(nullable = false, length = 16) public String newStatus;
    public Long userId;
    @Column(length = 500) public String note = "";
    public Instant createdAt = Instant.now();
}

/** Project-level risk snapshots used for the dashboard trend. */
@Entity @Table(name = "risk_scores")
class RiskScore {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(nullable = false) public Long projectId;
    public double score;
    @Column(columnDefinition = "TEXT") public String detailJson = "{}";
    public Instant createdAt = Instant.now();
}

@Entity @Table(name = "attack_paths")
class AttackPath {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(nullable = false) public Long projectId;
    @Column(nullable = false) public Long entryAssetId;
    @Column(nullable = false) public Long targetAssetId;
    public int hops;
    public double riskScore;
    @Column(columnDefinition = "TEXT") public String scoreFactorsJson = "[]";
    @Column(columnDefinition = "TEXT") public String explanation = "";
    public Instant createdAt = Instant.now();
}

@Entity @Table(name = "attack_path_nodes")
class AttackPathNode {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(nullable = false) public Long pathId;
    public int pos;
    @Column(nullable = false) public Long assetId;
    @Column(nullable = false, length = 10) public String role;               // entry | pivot | target
}

@Entity @Table(name = "attack_path_edges")
class AttackPathEdge {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(nullable = false) public Long pathId;
    public int pos;
    @Column(nullable = false) public Long fromAssetId;
    @Column(nullable = false) public Long toAssetId;
    @Column(nullable = false, length = 30) public String relation;
    @Column(length = 500) public String reason = "";
    public Long findingId;
}

@Entity @Table(name = "audit_logs")
class AuditLog {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    public Long orgId;
    public Long projectId;
    public Long userId;
    @Column(length = 254) public String userEmail;
    @Column(nullable = false, length = 60) public String action;
    @Column(length = 30) public String targetType;
    public Long targetId;
    @Column(length = 1000) public String detail = "";
    @Column(length = 45) public String ipAddress;
    public Instant createdAt = Instant.now();
}

@Entity @Table(name = "reports")
class Report {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
    @Column(nullable = false) public Long projectId;
    @Column(nullable = false, length = 16) public String kind;               // executive | technical
    @Column(length = 200) public String title;
    @Column(columnDefinition = "TEXT") public String content;                 // fully escaped HTML
    public Long createdBy;
    public Instant createdAt = Instant.now();
}
