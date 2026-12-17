package com.nexavise.sentinel;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

interface OrgRepo extends JpaRepository<Organization, Long> { Optional<Organization> findByName(String name); }
interface UserRepo extends JpaRepository<User, Long> {
    Optional<User> findByEmail(String email);
    List<User> findByOrgId(Long orgId);
}
interface ProjectRepo extends JpaRepository<Project, Long> {
    List<Project> findByOrgIdOrderByName(Long orgId);
    Optional<Project> findByOrgIdAndName(Long orgId, String name);
}
interface AssetRepo extends JpaRepository<Asset, Long> {
    List<Asset> findByProjectId(Long projectId);
    Optional<Asset> findByProjectIdAndValue(Long projectId, String value);
}
interface SvcRepo extends JpaRepository<AssetSvc, Long> { List<AssetSvc> findByAssetId(Long assetId); }
interface TechRepo extends JpaRepository<Technology, Long> { List<Technology> findByAssetId(Long assetId); }
interface LinkRepo extends JpaRepository<AssetLink, Long> {
    List<AssetLink> findByProjectId(Long projectId);
    List<AssetLink> findBySrcIdOrDstId(Long srcId, Long dstId);
    Optional<AssetLink> findBySrcIdAndDstIdAndRelation(Long srcId, Long dstId, String relation);
}
interface ScanRepo extends JpaRepository<Scan, Long> { List<Scan> findTop50ByProjectIdOrderByIdDesc(Long projectId); }
interface JobRepo extends JpaRepository<ScanJob, Long> { List<ScanJob> findByScanIdOrderById(Long scanId); }
interface ResultRepo extends JpaRepository<ScanResult, Long> { }
interface VulnRepo extends JpaRepository<Vulnerability, Long> { Optional<Vulnerability> findByVkey(String vkey); }
interface FindingRepo extends JpaRepository<Finding, Long> {
    List<Finding> findByProjectId(Long projectId);
    List<Finding> findByAssetId(Long assetId);
    Optional<Finding> findByProjectIdAndDedupKey(Long projectId, String dedupKey);
}
interface EvidenceRepo extends JpaRepository<FindingEvidence, Long> {
    List<FindingEvidence> findByFindingIdOrderByIdDesc(Long findingId);
    Optional<FindingEvidence> findFirstByFindingIdOrderByIdDesc(Long findingId);
}
interface HistoryRepo extends JpaRepository<FindingStatusHistory, Long> { List<FindingStatusHistory> findByFindingIdOrderByIdDesc(Long findingId); }
interface RiskRepo extends JpaRepository<RiskScore, Long> {
    List<RiskScore> findByProjectIdOrderByCreatedAt(Long projectId);
    Optional<RiskScore> findFirstByProjectIdOrderByIdDesc(Long projectId);
}
interface PathRepo extends JpaRepository<AttackPath, Long> { List<AttackPath> findByProjectIdOrderByRiskScoreDesc(Long projectId); }
interface NodeRepo extends JpaRepository<AttackPathNode, Long> {
    List<AttackPathNode> findByPathIdOrderByPos(Long pathId);
    List<AttackPathNode> findByPathIdIn(List<Long> pathIds);
}
interface EdgeRepo extends JpaRepository<AttackPathEdge, Long> {
    List<AttackPathEdge> findByPathIdOrderByPos(Long pathId);
    default List<AttackPathEdge> findByPathOrdered(Long pathId) { return findByPathIdOrderByPos(pathId); }
}
interface AuditRepo extends JpaRepository<AuditLog, Long> {
    List<AuditLog> findByOrgIdOrderByIdDesc(Long orgId, Pageable page);
    long countByActionAndUserEmailAndCreatedAtAfter(String action, String email, Instant after);
}
interface ReportRepo extends JpaRepository<Report, Long> { List<Report> findByProjectIdOrderByIdDesc(Long projectId); }
