// Generated from the ZENO Executive Intelligence Model v0.01 (Google Sheet snapshot in dashboard/data/sheet-snapshot.json).
// The definitions, weights and provisional thresholds of the model; the values come from this Zeno instance (zeiModel.js).
// Regenerate from a newer snapshot instead of editing by hand.
export const ZEI_DEFINITIONS = {
  "model": "ZENO Executive Intelligence Model v0.01",
  "thresholdStatus": "Provisional",
  "thresholds": {
    "VIS-001": {
      "green": 85,
      "amber": 60
    },
    "VIS-002": {
      "green": 85,
      "amber": 60
    },
    "VIS-003": {
      "green": null,
      "amber": null
    },
    "EXP-001": {
      "green": 85,
      "amber": 60
    },
    "EXP-002": {
      "green": 85,
      "amber": 60
    },
    "EXP-003": {
      "green": null,
      "amber": null
    },
    "PRO-001": {
      "green": 85,
      "amber": 60
    },
    "PRO-002": {
      "green": 85,
      "amber": 60
    },
    "PRO-003": {
      "green": null,
      "amber": null
    },
    "BIM-001": {
      "green": 85,
      "amber": 60
    },
    "BIM-002": {
      "green": 85,
      "amber": 60
    },
    "BIM-003": {
      "green": null,
      "amber": null
    },
    "GOV-001": {
      "green": 85,
      "amber": 60
    },
    "GOV-002": {
      "green": 85,
      "amber": 60
    },
    "GOV-003": {
      "green": null,
      "amber": null
    },
    "REG-001": {
      "green": 85,
      "amber": 60
    },
    "REG-002": {
      "green": 85,
      "amber": 60
    },
    "REG-003": {
      "green": null,
      "amber": null
    },
    "AGI-001": {
      "green": 85,
      "amber": 60
    },
    "AGI-002": {
      "green": 85,
      "amber": 60
    },
    "AGI-003": {
      "green": null,
      "amber": null
    },
    "MIG-001": {
      "green": 85,
      "amber": 60
    },
    "MIG-002": {
      "green": 85,
      "amber": 60
    },
    "MIG-003": {
      "green": null,
      "amber": null
    },
    "VIS": {
      "green": 85,
      "amber": 60
    },
    "EXP": {
      "green": 85,
      "amber": 60
    },
    "PRO": {
      "green": 85,
      "amber": 60
    },
    "BIM": {
      "green": 85,
      "amber": 60
    },
    "GOV": {
      "green": 85,
      "amber": 60
    },
    "REG": {
      "green": 85,
      "amber": 60
    },
    "AGI": {
      "green": 85,
      "amber": 60
    },
    "MIG": {
      "green": 85,
      "amber": 60
    },
    "OVERALL": {
      "green": 85,
      "amber": 60
    }
  },
  "perspectives": [
    {
      "id": "VIS",
      "name": "Cryptographic visibility",
      "question": "Do we know the scope and coverage of our estate?",
      "lifecycle": "Define / Discover",
      "weight": 0.15,
      "decisionFocus": "Coverage gaps and unlinked assets"
    },
    {
      "id": "EXP",
      "name": "Cryptographic exposure",
      "question": "Where are vulnerable or deprecated cryptographic implementations?",
      "lifecycle": "Discover / Diagnose",
      "weight": 0.15,
      "decisionFocus": "Prioritise vulnerable primitives"
    },
    {
      "id": "PRO",
      "name": "Protocol posture and PQC readiness",
      "question": "Can our services negotiate approved quantum-resistant mechanisms?",
      "lifecycle": "Discover / Diagnose",
      "weight": 0.1,
      "decisionFocus": "Separate key exchange from authentication"
    },
    {
      "id": "BIM",
      "name": "Business impact and HNDL",
      "question": "Which critical business services and long-lived information are exposed?",
      "lifecycle": "Define / Diagnose",
      "weight": 0.2,
      "decisionFocus": "Escalate material business risks"
    },
    {
      "id": "GOV",
      "name": "Governance and exceptions",
      "question": "Are our risks owned, managed and exceptions controlled?",
      "lifecycle": "Diagnose / Drive",
      "weight": 0.1,
      "decisionFocus": "Resolve ownership and overdue exceptions"
    },
    {
      "id": "REG",
      "name": "Regulatory assurance",
      "question": "Can we evidence conformity to applicable requirements?",
      "lifecycle": "Diagnose / Design",
      "weight": 0.1,
      "decisionFocus": "Close requirement and evidence gaps"
    },
    {
      "id": "AGI",
      "name": "Crypto agility and maturity",
      "question": "Can we transition our technologies and dependencies?",
      "lifecycle": "Diagnose / Design",
      "weight": 0.1,
      "decisionFocus": "Resolve platform and vendor dependencies"
    },
    {
      "id": "MIG",
      "name": "Migration and investment",
      "question": "Are migration initiatives delivering validated risk reduction?",
      "lifecycle": "Design / Drive",
      "weight": 0.1,
      "decisionFocus": "Assess delivery, funding and risk reduction"
    }
  ],
  "metrics": [
    {
      "id": "VIS-001",
      "perspectiveId": "VIS",
      "name": "Host scan coverage",
      "type": "KPI",
      "unit": "percent",
      "rule": "ratio",
      "polarity": "higher",
      "weight": 0.5,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "How much of the declared host scope has been scanned?",
      "numeratorDefinition": "Distinct in-scope hosts scanned successfully",
      "denominatorDefinition": "Distinct in-scope hosts",
      "sourceModule": "ACE + Discovery",
      "grain": "canonical host",
      "version": "0.01"
    },
    {
      "id": "VIS-002",
      "perspectiveId": "VIS",
      "name": "Architecture-to-discovery mapping coverage",
      "type": "KPI",
      "unit": "percent",
      "rule": "ratio",
      "polarity": "higher",
      "weight": 0.5,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "How many discovered assets are linked to the architecture?",
      "numeratorDefinition": "Distinct discovered assets linked to ACE element",
      "denominatorDefinition": "Distinct discovered assets",
      "sourceModule": "ACE + Discovery",
      "grain": "canonical asset",
      "version": "0.01"
    },
    {
      "id": "VIS-003",
      "perspectiveId": "VIS",
      "name": "Unassessed hosts",
      "type": "KRI",
      "unit": "count",
      "rule": "count",
      "polarity": "lower",
      "weight": 0,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "How many declared hosts remain unassessed?",
      "numeratorDefinition": "Distinct in-scope hosts without successful assessment",
      "denominatorDefinition": "",
      "sourceModule": "ACE + Discovery",
      "grain": "canonical host",
      "version": "0.01"
    },
    {
      "id": "EXP-001",
      "perspectiveId": "EXP",
      "name": "Quantum-vulnerable implementation rate",
      "type": "KRI",
      "unit": "percent",
      "rule": "ratio",
      "polarity": "lower",
      "weight": 0.5,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "What share of assessed implementations is quantum vulnerable?",
      "numeratorDefinition": "Distinct assessed implementations classified quantum vulnerable",
      "denominatorDefinition": "Distinct assessed implementations with determinate classification",
      "sourceModule": "Discovery",
      "grain": "cryptographic implementation",
      "version": "0.01"
    },
    {
      "id": "EXP-002",
      "perspectiveId": "EXP",
      "name": "Cryptographic inventory evidence coverage",
      "type": "KPI",
      "unit": "percent",
      "rule": "ratio",
      "polarity": "higher",
      "weight": 0.5,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "How many expected crypto implementations have usable evidence?",
      "numeratorDefinition": "Distinct in-scope implementations with current usable evidence",
      "denominatorDefinition": "Distinct expected in-scope implementations",
      "sourceModule": "Discovery + ACE",
      "grain": "cryptographic implementation",
      "version": "0.01"
    },
    {
      "id": "EXP-003",
      "perspectiveId": "EXP",
      "name": "Vulnerable crypto implementations",
      "type": "KRI",
      "unit": "count",
      "rule": "count",
      "polarity": "lower",
      "weight": 0,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "How many distinct implementations require assessment or remediation?",
      "numeratorDefinition": "Distinct assessed quantum-vulnerable implementations",
      "denominatorDefinition": "",
      "sourceModule": "Discovery",
      "grain": "cryptographic implementation",
      "version": "0.01"
    },
    {
      "id": "PRO-001",
      "perspectiveId": "PRO",
      "name": "PQC key establishment support",
      "type": "KPI",
      "unit": "percent",
      "rule": "ratio",
      "polarity": "higher",
      "weight": 0.5,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "What fraction of tested services offers approved PQC or hybrid key establishment?",
      "numeratorDefinition": "Distinct tested services offering approved PQC/hybrid key establishment",
      "denominatorDefinition": "Distinct services with determinate key establishment checks",
      "sourceModule": "Discovery",
      "grain": "network service",
      "version": "0.01"
    },
    {
      "id": "PRO-002",
      "perspectiveId": "PRO",
      "name": "Deprecated protocol exposure",
      "type": "KRI",
      "unit": "percent",
      "rule": "ratio",
      "polarity": "lower",
      "weight": 0.5,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "What share of tested services enables a prohibited or deprecated protocol?",
      "numeratorDefinition": "Distinct tested services allowing deprecated protocols",
      "denominatorDefinition": "Distinct applicable services with completed protocol checks",
      "sourceModule": "Discovery",
      "grain": "network service",
      "version": "0.01"
    },
    {
      "id": "PRO-003",
      "perspectiveId": "PRO",
      "name": "Service checks outstanding",
      "type": "KRI",
      "unit": "count",
      "rule": "count",
      "polarity": "lower",
      "weight": 0,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "How many candidate services are not yet verified?",
      "numeratorDefinition": "Distinct applicable services without completed crypto check",
      "denominatorDefinition": "",
      "sourceModule": "Discovery",
      "grain": "network service",
      "version": "0.01"
    },
    {
      "id": "BIM-001",
      "perspectiveId": "BIM",
      "name": "Critical business services exposed",
      "type": "KRI",
      "unit": "percent",
      "rule": "ratio",
      "polarity": "lower",
      "weight": 0.5,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "What fraction of assessed critical business services has material quantum exposure?",
      "numeratorDefinition": "Distinct assessed critical business services with a material exposure path",
      "denominatorDefinition": "Distinct critical services with completed impact assessment",
      "sourceModule": "ACE + Discovery",
      "grain": "business service",
      "version": "0.01"
    },
    {
      "id": "BIM-002",
      "perspectiveId": "BIM",
      "name": "HNDL exposure rate",
      "type": "KRI",
      "unit": "percent",
      "rule": "ratio",
      "polarity": "lower",
      "weight": 0.5,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "What share of assessed information assets breaches the confidentiality horizon?",
      "numeratorDefinition": "Distinct assessed information assets with applicable quantum exposure and confidentiality horizon breach",
      "denominatorDefinition": "Distinct information assets with required HNDL inputs and assessment",
      "sourceModule": "ACE + Discovery",
      "grain": "information asset",
      "version": "0.01"
    },
    {
      "id": "BIM-003",
      "perspectiveId": "BIM",
      "name": "Critical business services exposed (count)",
      "type": "KRI",
      "unit": "count",
      "rule": "count",
      "polarity": "lower",
      "weight": 0,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "How many critical business services have known exposure?",
      "numeratorDefinition": "Distinct assessed critical business services with a material exposure path",
      "denominatorDefinition": "",
      "sourceModule": "ACE + Discovery",
      "grain": "business service",
      "version": "0.01"
    },
    {
      "id": "GOV-001",
      "perspectiveId": "GOV",
      "name": "Overdue accepted exceptions",
      "type": "KRI",
      "unit": "percent",
      "rule": "ratio",
      "polarity": "lower",
      "weight": 0.5,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "What share of active exceptions has passed its approved expiry date?",
      "numeratorDefinition": "Distinct active exceptions past expiry without renewal",
      "denominatorDefinition": "Distinct active exceptions with expiry assessment",
      "sourceModule": "Risk / Governance",
      "grain": "exception",
      "version": "0.01"
    },
    {
      "id": "GOV-002",
      "perspectiveId": "GOV",
      "name": "Risk ownership coverage",
      "type": "KPI",
      "unit": "percent",
      "rule": "ratio",
      "polarity": "higher",
      "weight": 0.5,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "What share of open crypto risks has an accountable owner?",
      "numeratorDefinition": "Distinct open crypto risks with assigned accountable owner",
      "denominatorDefinition": "Distinct open crypto risk findings",
      "sourceModule": "Discovery / Diagnose",
      "grain": "risk finding",
      "version": "0.01"
    },
    {
      "id": "GOV-003",
      "perspectiveId": "GOV",
      "name": "Open P1 risks",
      "type": "KRI",
      "unit": "count",
      "rule": "count",
      "polarity": "lower",
      "weight": 0,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "How many immediate-priority findings remain open?",
      "numeratorDefinition": "Distinct open risks with priority P1",
      "denominatorDefinition": "",
      "sourceModule": "Discovery / Diagnose",
      "grain": "risk finding",
      "version": "0.01"
    },
    {
      "id": "REG-001",
      "perspectiveId": "REG",
      "name": "Requirement conformity",
      "type": "KPI",
      "unit": "percent",
      "rule": "ratio",
      "polarity": "higher",
      "weight": 0.5,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "What fraction of assessed applicable requirements is fully conformant?",
      "numeratorDefinition": "Distinct assessed applicable requirements judged fully conformant",
      "denominatorDefinition": "Distinct applicable requirements with determinate conformity assessment",
      "sourceModule": "Regulatory assessment",
      "grain": "requirement assessment",
      "version": "0.01"
    },
    {
      "id": "REG-002",
      "perspectiveId": "REG",
      "name": "Applicable requirement assessment coverage",
      "type": "KPI",
      "unit": "percent",
      "rule": "ratio",
      "polarity": "higher",
      "weight": 0.5,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "What proportion of applicable requirements has been assessed with evidence?",
      "numeratorDefinition": "Distinct applicable requirements with completed evidence assessment",
      "denominatorDefinition": "Distinct applicable requirements identified",
      "sourceModule": "Regulatory assessment + ACE evidence",
      "grain": "requirement assessment",
      "version": "0.01"
    },
    {
      "id": "REG-003",
      "perspectiveId": "REG",
      "name": "Open nonconformities",
      "type": "KRI",
      "unit": "count",
      "rule": "count",
      "polarity": "lower",
      "weight": 0,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "How many confirmed nonconformities remain open?",
      "numeratorDefinition": "Distinct open regulatory nonconformities",
      "denominatorDefinition": "",
      "sourceModule": "Regulatory assessment",
      "grain": "finding",
      "version": "0.01"
    },
    {
      "id": "AGI-001",
      "perspectiveId": "AGI",
      "name": "Vendor product PQC readiness",
      "type": "KPI",
      "unit": "percent",
      "rule": "ratio",
      "polarity": "higher",
      "weight": 0.5,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "What share of mapped products has verified relevant PQC capability?",
      "numeratorDefinition": "Distinct assessed products with verified applicable PQC support",
      "denominatorDefinition": "Distinct products with determinate vendor capability assessments",
      "sourceModule": "Discovery / vendor evidence",
      "grain": "product/version",
      "version": "0.01"
    },
    {
      "id": "AGI-002",
      "perspectiveId": "AGI",
      "name": "Crypto agility attainment",
      "type": "KPI",
      "unit": "percent",
      "rule": "ratio",
      "polarity": "higher",
      "weight": 0.5,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "What share of assessed technology components meets agreed crypto agility criteria?",
      "numeratorDefinition": "Distinct assessed tech components meeting agreed agility criteria",
      "denominatorDefinition": "Distinct technology components with determinate agility assessment",
      "sourceModule": "ACE + Discovery",
      "grain": "technology component",
      "version": "0.01"
    },
    {
      "id": "AGI-003",
      "perspectiveId": "AGI",
      "name": "Unsupported products",
      "type": "KRI",
      "unit": "count",
      "rule": "count",
      "polarity": "lower",
      "weight": 0,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "How many assessed products lack a supported migration path?",
      "numeratorDefinition": "Distinct assessed products with no supported migration path",
      "denominatorDefinition": "",
      "sourceModule": "Discovery / Design",
      "grain": "product/version",
      "version": "0.01"
    },
    {
      "id": "MIG-001",
      "perspectiveId": "MIG",
      "name": "On-time migration milestone delivery",
      "type": "KPI",
      "unit": "percent",
      "rule": "ratio",
      "polarity": "higher",
      "weight": 0.5,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "Are due milestones completed by their approved dates?",
      "numeratorDefinition": "Distinct due milestones completed on or before baseline date",
      "denominatorDefinition": "Distinct milestones due by reporting date",
      "sourceModule": "Migration roadmap / Drive",
      "grain": "milestone",
      "version": "0.01"
    },
    {
      "id": "MIG-002",
      "perspectiveId": "MIG",
      "name": "Validated risk treatment closure",
      "type": "KPI",
      "unit": "percent",
      "rule": "ratio",
      "polarity": "higher",
      "weight": 0.5,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "Are tracked risks closed with evidence of treatment effectiveness?",
      "numeratorDefinition": "Distinct baseline risks validated as treated or closed",
      "denominatorDefinition": "Distinct tracked baseline risks",
      "sourceModule": "Risk / Drive",
      "grain": "risk finding",
      "version": "0.01"
    },
    {
      "id": "MIG-003",
      "perspectiveId": "MIG",
      "name": "Approved migration budget",
      "type": "KPI",
      "unit": "SAR",
      "rule": "sum",
      "polarity": "neutral",
      "weight": 0,
      "minCoverage": 0.8,
      "maxAge": 30,
      "question": "How much approved funding is committed to migration?",
      "numeratorDefinition": "Sum of approved work package budget in SAR",
      "denominatorDefinition": "",
      "sourceModule": "Migration portfolio",
      "grain": "work package",
      "version": "0.01"
    }
  ]
};
