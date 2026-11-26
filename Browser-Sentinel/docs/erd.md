# Entity relationship diagram

```mermaid
erDiagram
    Organization ||--o{ User : "has members"
    Organization ||--o{ RulePack : "can reference global packs"
    Organization ||--o{ AnalysisProfile : "owns profiles"
    Organization ||--o{ ExtensionPackage : "owns uploads"
    Organization ||--o{ AuditLog : "records actions"
    Organization ||--o{ FindingSuppression : "scopes suppressions"
    User ||--o{ AnalysisProfile : "created"
    User ||--o{ ExtensionPackage : "uploaded"
    User ||--o{ ScanHistory : "triggered"
    User ||--o{ Report : "generated"
    User ||--o{ FindingReview : "reviewed"
    User ||--o{ FindingSuppression : "suppressed"
    User ||--o{ AuditLog : "performed"
    RulePack ||--o{ AnalysisProfile : "selected by"
    AnalysisProfile ||--o{ ExtensionPackage : "chosen for"
    ExtensionPackage ||--o{ ExtensionVersion : "produces"
    ExtensionPackage ||--o{ ScanHistory : "tracked by"
    ExtensionVersion ||--o| ManifestAnalysis : "analyzed by"
    ExtensionVersion ||--o{ JavaScriptFile : "contains"
    ExtensionVersion ||--o{ StaticScanResult : "has static findings"
    ExtensionVersion ||--o{ PrivacyFinding : "has privacy findings"
    ExtensionVersion ||--o| RiskAssessment : "assessed by"
    ExtensionVersion ||--o{ Report : "reported by"
    ScanHistory }o--o| ExtensionVersion : "referenced version"
    ManifestAnalysis ||--o{ PermissionFinding : "has permission findings"
    RiskAssessment ||--o{ SecurityRecommendation : "recommends"
    StaticScanResult }o--o| JavaScriptFile : "found in"

    Organization {
        uuid id PK
        string name
        string slug
        datetime created_at
    }
    User {
        uuid id PK
        string username
        string email
        string role
        uuid organization_id FK
        boolean is_active
    }
    RulePack {
        uuid id PK
        string name
        string version
        string description
        json rules
        boolean is_active
        datetime created_at
    }
    AnalysisProfile {
        uuid id PK
        uuid organization_id FK
        uuid created_by_id FK
        uuid rule_pack_id FK
        string name
        string slug
        string description
        boolean enable_javascript
        boolean enable_python_ast
        boolean enable_semgrep
        boolean enable_privacy
        int max_findings
        boolean is_default
        datetime created_at
        datetime updated_at
    }
    ExtensionPackage {
        uuid id PK
        uuid organization_id FK
        uuid uploaded_by_id FK
        uuid profile_id FK
        string original_name
        string file
        string sha256
        bigint size_bytes
        string status
        string error
        datetime uploaded_at
    }
    ExtensionVersion {
        uuid id PK
        uuid package_id FK
        string name
        string version
        int manifest_version
        string description
        string rule_pack_version
        datetime created_at
    }
    ManifestAnalysis {
        uuid id PK
        uuid version_id FK
        json raw_manifest
        int manifest_version
        string name
        string version
        json permissions
        json host_permissions
        json configuration
        json findings
        datetime created_at
    }
    PermissionFinding {
        uuid id PK
        uuid analysis_id FK
        string permission
        string category
        string severity
        string title
        string explanation
        string evidence
        string recommendation
    }
    JavaScriptFile {
        uuid id PK
        uuid version_id FK
        string path
        bigint size_bytes
        string sha256
        boolean is_javascript
        boolean is_html
    }
    StaticScanResult {
        uuid id PK
        uuid version_id FK
        uuid file_id FK
        string rule_id
        string category
        string severity
        string title
        string message
        string explanation
        string path
        int line
        int column
        string evidence
        string recommendation
        string source
    }
    PrivacyFinding {
        uuid id PK
        uuid version_id FK
        string indicator
        string category
        string severity
        string title
        string explanation
        string evidence
        string recommendation
    }
    RiskAssessment {
        uuid id PK
        uuid version_id FK
        int score
        string level
        string summary
        string model_version
        json factors
        datetime created_at
    }
    SecurityRecommendation {
        uuid id PK
        uuid assessment_id FK
        string title
        string detail
        int priority
        string category
    }
    ScanHistory {
        uuid id PK
        uuid package_id FK
        uuid version_id FK
        string status
        uuid triggered_by_id FK
        datetime started_at
        datetime finished_at
        string error
        string task_id
        int progress
        string stage
    }
    Report {
        uuid id PK
        uuid version_id FK
        uuid generated_by_id FK
        string format
        string file
        datetime created_at
    }
    AuditLog {
        uuid id PK
        uuid organization_id FK
        uuid user_id FK
        string action
        string target_type
        string target_id
        json metadata
        string ip_address
        datetime created_at
    }
    FindingReview {
        uuid id PK
        uuid reviewer_id FK
        string status
        string note
        int content_type_id FK
        uuid object_id
        datetime created_at
        datetime updated_at
    }
    FindingSuppression {
        uuid id PK
        uuid organization_id FK
        int content_type_id FK
        uuid object_id
        string fingerprint
        string reason
        uuid created_by_id FK
        datetime expires_at
        datetime created_at
    }
```

## Notes

- `ExtensionPackage.id`, `ExtensionVersion.id`, and all analysis record ids are UUID primary keys.
- Django's `AUTH_USER_MODEL` is `analysis.User`, which extends `AbstractUser`.
- `ExtensionPackage.profile` is the resolved `AnalysisProfile` FK. If it is null, the engine falls back to the organization/default profile.
- `ExtensionVersion.rule_pack_version` records the rule pack version used for that analysis, so historical results remain reproducible.
- `RulePack` is globally versioned with a unique `(name, version)` constraint; `AnalysisProfile` is tenant-aware through `organization_id`.
- `FindingReview` uses a generic foreign key (`content_type`, `object_id`) that can target `StaticScanResult`, `PermissionFinding`, or `PrivacyFinding`; one reviewer may have one review per finding.
- `FindingSuppression` is keyed by `organization` plus a normalized `fingerprint`, with one global fingerprint allowed when `organization_id` is null. Its generic foreign key records the finding that created the suppression.
- `ScanHistory` tracks `queued`, `analyzing`, `completed`, and `failed` scans with bounded Celery task ids, progress values, stages, and errors.
- `Report.file` is stored under `MEDIA_ROOT/reports/`; package uploads are stored under `MEDIA_ROOT/uploads/`.
- Severity values are `critical`, `high`, `medium`, `low`, and `info`.
- Migration `0003_seed_rulepack` seeds the built-in rule pack and the `default-professional` profile.
