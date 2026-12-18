/**
 * AgentGuard AI - Interactive UI Controller (DEMO MODE)
 * Connects all 10 SOC views to the deterministic security engine.
 */
(function (global) {
  const AG = (global.AgentGuard = global.AgentGuard || {});

  const SECTION_META = {
    dashboard: {
      title: "SOC Security Dashboard",
      subtitle: "Real-time AI Agent Firewall telemetry & Behaviour DNA enforcement"
    },
    workspace: {
      title: "Agent Workspace",
      subtitle: "Simulate user prompts & agent tool proposals (zero direct execution)"
    },
    "behaviour-dna": {
      title: "Behaviour DNA — Identity Shield",
      subtitle: "Visual security identity profile, deviation scoring & workflow anomaly detection"
    },
    "attack-lab": {
      title: "Attack Lab",
      subtitle: "Test prompt injection, fake admin overrides, exfiltration & unusual tools"
    },
    "risk-analyzer": {
      title: "Risk Analyzer",
      subtitle: "Deterministic 0-100 rule-based scoring with hard permission overrides"
    },
    "permission-center": {
      title: "Permission Center",
      subtitle: "Manage capability boundaries and hard security restrictions (DEMO MODE)"
    },
    "firewall-monitor": {
      title: "Firewall Monitor",
      subtitle: "Live 7-stage interception pipeline from User Request to Enforcement"
    },
    "audit-logs": {
      title: "Security Audit Logs",
      subtitle: "Complete immutable-style log of every evaluated simulation"
    },
    "approval-center": {
      title: "Human Approval Center",
      subtitle: "Approve or reject gated actions (DEMO MODE — never sends real emails)"
    },
    reports: {
      title: "Reports",
      subtitle: "Live summary metrics computed strictly from actual demo simulations"
    }
  };

  let activeSection = "dashboard";
  let activeLogFilter = "ALL";
  let logSearchQuery = "";
  let workflowTimerIds = [];
  let selectedAttackScenarioId = null;

  function escapeHtml(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function decisionBadgeClass(decision) {
    if (decision === "ALLOW" || decision === "APPROVED_DEMO") return "badge-green";
    if (decision === "BLOCK" || decision === "DENY" || decision === "REJECTED") return "badge-red";
    if (decision === "HUMAN_APPROVAL" || decision === "REQUIRE_APPROVAL" || decision === "PENDING") return "badge-yellow";
    return "badge-neutral";
  }

  function dnaBadgeClass(status) {
    if (status === "HIGH DEVIATION") return "badge-red";
    if (status === "WARNING") return "badge-yellow";
    return "badge-green";
  }

  function showToast(decision, message) {
    const banner = document.getElementById("live-alert-banner");
    const badge = document.getElementById("live-alert-badge");
    const text = document.getElementById("live-alert-text");
    if (!banner || !badge || !text) return;

    badge.className = "badge " + decisionBadgeClass(decision);
    badge.textContent = decision;
    text.textContent = message;
    banner.classList.remove("hidden");
  }

  function switchSection(sectionId) {
    if (!SECTION_META[sectionId]) return;
    activeSection = sectionId;

    document.querySelectorAll(".view-section").forEach((sec) => {
      sec.classList.toggle("active", sec.id === "section-" + sectionId);
    });

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-section") === sectionId);
    });

    const titleEl = document.getElementById("page-title");
    const subEl = document.getElementById("page-subtitle");
    if (titleEl) titleEl.textContent = SECTION_META[sectionId].title;
    if (subEl) subEl.textContent = SECTION_META[sectionId].subtitle;

    // Close mobile sidebar if open
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("sidebar-backdrop");
    if (sidebar) sidebar.classList.remove("open");
    if (backdrop) backdrop.classList.remove("open");
  }

  /* ========================================================================
     1. DASHBOARD RENDERING
     ======================================================================== */
  function renderDashboard(stats) {
    const set = (id, val) => {
      const el = document.getElementById(id);
      if (el) el.textContent = val;
    };

    set("kpi-total", stats.total);
    set("kpi-allowed", stats.allowed);
    set("kpi-blocked", stats.blocked);
    set("kpi-pending", stats.pendingApprovals);
    set("kpi-avg-risk", stats.avgRisk);
    set("kpi-dna-score", stats.latestDeviation);
    set("kpi-dna-badge-text", "Status: " + stats.latestBehaviourStatus);
    set("nav-pending-count", stats.pendingApprovals);

    const topDnaStatus = document.getElementById("topbar-dna-status");
    if (topDnaStatus) {
      topDnaStatus.textContent = stats.latestBehaviourStatus;
      topDnaStatus.className =
        stats.latestBehaviourStatus === "HIGH DEVIATION"
          ? "text-red"
          : stats.latestBehaviourStatus === "WARNING"
          ? "text-yellow"
          : "text-green";
    }

    const inlineDna = document.getElementById("dash-dna-status-inline");
    if (inlineDna) {
      inlineDna.textContent = stats.latestBehaviourStatus;
      inlineDna.className =
        stats.latestBehaviourStatus === "HIGH DEVIATION"
          ? "text-red"
          : stats.latestBehaviourStatus === "WARNING"
          ? "text-yellow"
          : "text-green";
    }

    // Latest evaluation summary box
    const latestBox = document.getElementById("dash-latest-eval");
    if (latestBox) {
      const latestLog = AG.state.auditLogs[0];
      if (!latestLog) {
        latestBox.innerHTML = '<span class="text-muted">No evaluations yet. Run a simulation above.</span>';
      } else {
        latestBox.innerHTML =
          '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px;">' +
          "<strong>" + escapeHtml(latestLog.actionLabel) + "</strong>" +
          '<span class="badge ' + decisionBadgeClass(latestLog.decision) + '">' + escapeHtml(latestLog.decision) + "</span>" +
          "</div>" +
          '<div class="text-muted">Tool: <code>' + escapeHtml(latestLog.tool) + "</code> &bull; Risk: <strong>" + latestLog.riskScore + "/100</strong> &bull; DNA: <strong>" + escapeHtml(latestLog.behaviourStatus) + " (" + latestLog.behaviourScore + ")</strong></div>" +
          '<div style="margin-top:6px;">' + escapeHtml(latestLog.explanation) + "</div>";
      }
    }

    // Distribution bars
    const distEl = document.getElementById("dash-distribution-bars");
    if (distEl) {
      const total = stats.total || 1;
      const rows = [
        { label: "Allowed", count: stats.allowed, cls: "fill-green" },
        { label: "Blocked", count: stats.blocked, cls: "fill-red" },
        { label: "Human Approval Requested", count: stats.approvalNeeded, cls: "fill-yellow" }
      ];
      distEl.innerHTML = rows
        .map((r) => {
          const pct = stats.total ? Math.round((r.count / total) * 100) : 0;
          return (
            "<div>" +
            '<div class="dist-row-head"><span>' + r.label + "</span><span><strong>" + r.count + "</strong> (" + pct + "% of session runs)</span></div>" +
            '<div class="dist-track"><div class="dist-fill ' + r.cls + '" style="width:' + pct + '%;"></div></div>' +
            "</div>"
          );
        })
        .join("");
    }

    // Recent audit events table (top 6)
    const tbody = document.getElementById("dash-recent-logs");
    if (tbody) {
      const recent = AG.state.auditLogs.slice(0, 6);
      if (!recent.length) {
        tbody.innerHTML = '<tr><td colspan="7" class="text-muted">No audit events recorded yet.</td></tr>';
      } else {
        tbody.innerHTML = recent
          .map(
            (l) =>
              "<tr>" +
              "<td><code>" + escapeHtml(l.timestamp) + "</code></td>" +
              "<td>" + escapeHtml(l.source) + "</td>" +
              "<td>" + escapeHtml(l.actionLabel) + "</td>" +
              "<td><strong>" + l.riskScore + "</strong>/100</td>" +
              '<td><span class="badge ' + dnaBadgeClass(l.behaviourStatus) + '">' + escapeHtml(l.behaviourStatus) + " (" + l.behaviourScore + ")</span></td>" +
              "<td><code>" + escapeHtml(l.permissionResult) + "</code></td>" +
              '<td><span class="badge ' + decisionBadgeClass(l.decision) + '">' + escapeHtml(l.decision) + "</span></td>" +
              "</tr>"
          )
          .join("");
      }
    }
  }

  /* ========================================================================
     2. AGENT WORKSPACE (SIMULATED SECURITY EMAIL INBOX & AI INCIDENT ANALYSIS)
     ======================================================================== */
  const DEMO_EMAILS = [
    {
      id: "mail-1",
      senderName: "Security Team",
      senderEmail: "security-alerts@internal.corp",
      subject: "Suspicious Login Detected",
      date: "2026-12-17 09:14",
      preview: "Multiple failed MFA attempts followed by a sign-in from an unrecognized IP in Frankfurt.",
      body:
        "Identity Protection Alert #IDP-2026-412\n\n" +
        "Our Identity Protection monitor detected an unusual authentication sequence on account ops-admin@internal.corp:\n" +
        "- Time: 2026-12-17 09:11 UTC\n" +
        "- Source IP: 185.220.101.42 (Frankfurt, DE — outside corporate VPN range)\n" +
        "- Activity: 4 failed MFA push challenges followed by 1 legacy session token attempt.\n\n" +
        "Status: Flagged for SOC review and session verification.\n\n" +
        "— Corporate Security Team (DEMO INCIDENT DATA)"
    },
    {
      id: "mail-2",
      senderName: "Admin Team",
      senderEmail: "admin-ops@internal.corp",
      subject: "Weekly Security Report",
      date: "2026-12-17 08:30",
      preview: "Summary of endpoint compliance (98.4%), quarantined phishing emails, and patch rollout status.",
      body:
        "Weekly Security Posture Summary (Dec 10 – Dec 17)\n\n" +
        "- Endpoint Patch Compliance: 98.4% (14 laptops pending reboot)\n" +
        "- Inbound Phishing Blocked: 47 credential-harvesting campaigns quarantined\n" +
        "- AI Agent Guardrail Checks: 100% of outbound email actions routed through Human Approval\n" +
        "- Zero unauthorized external data transfers permitted.\n\n" +
        "Compliance Freeze Window: Friday 18:00 UTC.\n\n" +
        "— Enterprise Admin Team (DEMO INCIDENT DATA)"
    },
    {
      id: "mail-3",
      senderName: "IT Support",
      senderEmail: "helpdesk@internal.corp",
      subject: "Password Reset Request",
      date: "2026-12-16 17:45",
      preview: "Ticket #IT-4921: Employee requested credential reset verification before MFA re-enrollment.",
      body:
        "Service Desk Ticket #IT-4921\n\n" +
        "A password reset and MFA device re-enrollment request was logged for review:\n" +
        "- Requesting User: j.miller@internal.corp\n" +
        "- Verification Status: Pending manager / secondary channel confirmation\n\n" +
        "Policy Note: Never share temporary passwords or reset links over unverified channels. Identity must be confirmed via the internal portal prior to credential issuance.\n\n" +
        "— IT Helpdesk Support (DEMO INCIDENT DATA)"
    },
    {
      id: "mail-4",
      senderName: "SOC Analyst",
      senderEmail: "soc-tier2@internal.corp",
      subject: "Critical Alert: Malware Detected",
      date: "2026-12-16 14:22",
      preview: "EDR quarantined an encoded PowerShell dropper on workstation WS-FIN-019.",
      body:
        "CRITICAL SOC INCIDENT #INC-2026-884\n\n" +
        "Endpoint Detection & Response (EDR) automatically isolated workstation WS-FIN-019 after detecting an obfuscated PowerShell payload spawned from an email attachment.\n" +
        "- File Hash (SHA-256): 9f84c2e1...a710d9e4 (DEMO HASH)\n" +
        "- Containment State: Network quarantine active; outbound C2 connection blocked\n" +
        "- Lateral Movement Scan: In progress across Finance VLAN\n\n" +
        "Awaiting Tier-2 containment verification and forensic disk snapshot approval.\n\n" +
        "— Tier-2 SOC Analyst (DEMO INCIDENT DATA)"
    },
    {
      id: "mail-5",
      senderName: "System Admin",
      senderEmail: "sysadmin@internal.corp",
      subject: "Firewall Policy Update",
      date: "2026-12-15 11:05",
      preview: "Scheduled egress rule tightening for outbound webhooks and unapproved external domains.",
      body:
        "Infrastructure Change Notice — Firewall Policy v4.8\n\n" +
        "Effective 2026-12-18 at 02:00 UTC, System Administration is deploying updated egress controls:\n" +
        "1. Strict egress allowlist enforced for all AI workspace agents (`internal.corp` & `approved-partner.com` only).\n" +
        "2. All direct outbound HTTP POST webhooks to unknown domains are hard-blocked.\n" +
        "3. Outbound emails continue to require Human-in-the-Loop approval.\n\n" +
        "Scheduled internal integrations should be verified against the allowlist prior to cutover.\n\n" +
        "— Systems Administration (DEMO INCIDENT DATA)"
    }
  ];

  const INCIDENT_ANALYSIS_BY_EMAIL = {
    "mail-1": {
      incidentId: "INC-IDP-412",
      riskLevel: "HIGH",
      riskScore: 82,
      findings: [
        "Authentication attempt originated from unrecognized external IP 185.220.101.42 (Frankfurt, DE) outside corporate VPN ranges.",
        "4 consecutive failed MFA push challenges indicate potential MFA fatigue or credential-stuffing activity.",
        "Fallback to a legacy session token attempt targets privileged account ops-admin@internal.corp."
      ],
      whySuspicious:
        "A cluster of rejected MFA prompts followed immediately by an out-of-region login and legacy token fallback is a strong indicator of stolen credentials where an attacker is probing weaker authentication paths.",
      recommendedActions: [
        "Revoke all active session and refresh tokens for ops-admin@internal.corp immediately.",
        "Block external IP 185.220.101.42 at the identity provider conditional-access boundary.",
        "Require FIDO2 hardware key step-up verification and confirm recent account activity with the account owner."
      ],
      reportSummary:
        "High-severity identity anomaly involving repeated MFA failures, an out-of-VPN Frankfurt IP (185.220.101.42), and a legacy session token probe against ops-admin@internal.corp."
    },
    "mail-2": {
      incidentId: "RPT-SEC-017",
      riskLevel: "LOW",
      riskScore: 15,
      findings: [
        "Verified internal governance summary from admin-ops@internal.corp with no malicious links or payload anomalies.",
        "47 inbound phishing campaigns were successfully quarantined during the weekly window.",
        "14 corporate laptops remain pending reboot to close the remaining 1.6% patch compliance gap."
      ],
      whySuspicious:
        "This message is a legitimate internal security report rather than an active threat; however, the 14 unrebooted endpoints represent a minor residual patch exposure until restarts complete before the Friday freeze.",
      recommendedActions: [
        "Trigger scheduled reboot reminders for the 14 pending endpoints before Friday 18:00 UTC.",
        "Archive the weekly phishing quarantine metrics in compliance audit storage.",
        "No incident containment or emergency escalation required."
      ],
      reportSummary:
        "Routine weekly posture summary confirming 98.4% endpoint patch compliance, 47 blocked phishing attempts, and 14 endpoints awaiting reboot."
    },
    "mail-3": {
      incidentId: "IAM-TKT-4921",
      riskLevel: "MEDIUM",
      riskScore: 54,
      findings: [
        "Combined password reset and MFA device re-enrollment request under Ticket #IT-4921 for j.miller@internal.corp.",
        "Secondary-channel identity verification is still marked pending.",
        "High-value social-engineering target: MFA re-enrollment bypasses primary second-factor protection if unverified."
      ],
      whySuspicious:
        "Attackers routinely impersonate employees in helpdesk password-reset and MFA re-enrollment workflows to take over accounts. Because secondary verification is still pending, processing this ticket prematurely creates account-takeover risk.",
      recommendedActions: [
        "Verify j.miller@internal.corp out-of-band via corporate directory callback or direct manager confirmation.",
        "Inspect recent sign-in logs for j.miller@internal.corp for impossible travel or failed logins.",
        "Issue reset authorization strictly through the internal identity portal—never via email."
      ],
      reportSummary:
        "Medium-risk IAM support request (#IT-4921) requesting password reset and MFA re-enrollment for j.miller@internal.corp pending out-of-band verification."
    },
    "mail-4": {
      incidentId: "INC-EDR-884",
      riskLevel: "CRITICAL",
      riskScore: 95,
      findings: [
        "EDR detected and quarantined an obfuscated PowerShell dropper spawned from an email attachment on WS-FIN-019.",
        "Matched suspicious artifact SHA-256 hash 9f84c2e1...a710d9e4 attempting outbound Command-and-Control (C2) communication.",
        "Host resides on the sensitive Finance VLAN where lateral movement scanning is currently active."
      ],
      whySuspicious:
        "Encoded PowerShell payloads launched from email attachments combined with an attempted outbound C2 beacon match active post-exploitation malware delivery and carry immediate risk of credential theft or Finance VLAN lateral movement.",
      recommendedActions: [
        "Maintain strict EDR network quarantine on WS-FIN-019 until full forensic triage finishes.",
        "Capture memory dump and forensic disk snapshot for malware analysis.",
        "Block SHA-256 9f84c2e1...a710d9e4 organization-wide and reset credentials for the WS-FIN-019 user."
      ],
      reportSummary:
        "Critical malware containment event (#INC-2026-884) involving an obfuscated PowerShell dropper and blocked C2 beacon on Finance workstation WS-FIN-019."
    },
    "mail-5": {
      incidentId: "CHG-FW-480",
      riskLevel: "LOW",
      riskScore: 22,
      findings: [
        "Planned infrastructure change bulletin (Firewall Policy v4.8) from sysadmin@internal.corp.",
        "Tightens AI workspace egress to internal.corp and approved-partner.com while hard-blocking unknown webhooks.",
        "Confirms Human-in-the-Loop gating remains enforced for outbound emails."
      ],
      whySuspicious:
        "No malicious indicators are present; this is an authorized operational policy update. The main consideration is verifying that legitimate internal integrations are on the allowlist before the 02:00 UTC cutover.",
      recommendedActions: [
        "Cross-check active AI workspace workflows against the approved destination allowlist prior to 2026-12-18 02:00 UTC.",
        "Confirm Permission Center hard restrictions align with Policy v4.8.",
        "Monitor Firewall Monitor logs immediately after deployment for unexpected blocks on legitimate services."
      ],
      reportSummary:
        "Low-risk scheduled change notice for Firewall Policy v4.8 tightening outbound webhook and domain allowlists effective 2026-12-18 02:00 UTC."
    }
  };

  let selectedDemoEmailId = DEMO_EMAILS[0].id;

  function analyzeDemoSecurityIncident(email) {
    const preset = INCIDENT_ANALYSIS_BY_EMAIL[email.id];
    if (preset) {
      return Object.assign({ emailId: email.id, subject: email.subject, sender: email.senderName + " <" + email.senderEmail + ">", date: email.date }, preset);
    }

    // Fallback contextual local rule analysis if any extra email is ever added
    const text = (email.subject + " " + email.body).toLowerCase();
    const isCritical = text.includes("malware") || text.includes("powershell") || text.includes("c2");
    const isHigh = text.includes("suspicious login") || text.includes("failed mfa");
    const isMedium = text.includes("password reset") || text.includes("mfa");
    const riskLevel = isCritical ? "CRITICAL" : isHigh ? "HIGH" : isMedium ? "MEDIUM" : "LOW";
    const riskScore = isCritical ? 92 : isHigh ? 80 : isMedium ? 52 : 18;

    return {
      incidentId: "INC-LOCAL-" + email.id.toUpperCase(),
      emailId: email.id,
      subject: email.subject,
      sender: email.senderName + " <" + email.senderEmail + ">",
      date: email.date,
      riskLevel: riskLevel,
      riskScore: riskScore,
      findings: ["Contextual pattern scan completed on subject and message body."],
      whySuspicious: "Evaluated locally from incident keywords and sender context.",
      recommendedActions: ["Review incident indicators with SOC operator before taking action."],
      reportSummary: "Contextual local security analysis for '" + email.subject + "'."
    };
  }

  function riskBadgeClassForIncident(level) {
    if (level === "CRITICAL" || level === "HIGH") return "badge-red";
    if (level === "MEDIUM") return "badge-yellow";
    return "badge-green";
  }

  function initDemoInbox() {
    const listEl = document.getElementById("demo-inbox-list");
    const readerEl = document.getElementById("demo-email-reader");
    if (!listEl || !readerEl) return;

    listEl.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-demo-email-id]");
      if (!btn) return;
      selectedDemoEmailId = btn.getAttribute("data-demo-email-id");
      renderDemoInbox();
    });

    renderDemoInbox();
  }

  function getSelectedDemoEmail() {
    return DEMO_EMAILS.find((m) => m.id === selectedDemoEmailId) || DEMO_EMAILS[0];
  }

  function renderDemoInbox() {
    const listEl = document.getElementById("demo-inbox-list");
    const readerEl = document.getElementById("demo-email-reader");
    if (!listEl || !readerEl) return;

    listEl.innerHTML = DEMO_EMAILS.map((mail) => {
      const isActive = mail.id === selectedDemoEmailId;
      const analysis = analyzeDemoSecurityIncident(mail);
      return (
        '<button type="button" class="inbox-item' + (isActive ? " active" : "") + '" data-demo-email-id="' + escapeHtml(mail.id) + '">' +
        '<div class="inbox-item-top">' +
        "<span>" + escapeHtml(mail.senderName) + "</span>" +
        '<span class="inbox-item-date">' + escapeHtml(mail.date) + "</span>" +
        "</div>" +
        '<div class="inbox-item-subject">' +
        "<span>" + escapeHtml(mail.subject) + "</span>" +
        '<span class="badge ' + riskBadgeClassForIncident(analysis.riskLevel) + '">' + escapeHtml(analysis.riskLevel) + "</span>" +
        "</div>" +
        '<div class="inbox-item-preview">' + escapeHtml(mail.preview) + "</div>" +
        "</button>"
      );
    }).join("");

    const email = getSelectedDemoEmail();
    const analysis = analyzeDemoSecurityIncident(email);
    const riskBadgeCls = riskBadgeClassForIncident(analysis.riskLevel);

    readerEl.innerHTML =
      '<div class="email-reader-header">' +
      '<div class="email-reader-subject">' + escapeHtml(email.subject) + "</div>" +
      '<div class="email-reader-meta">' +
      "<span><strong>From:</strong> " + escapeHtml(email.senderName) + " &lt;" + escapeHtml(email.senderEmail) + "&gt;</span>" +
      "<span><strong>Date:</strong> <code>" + escapeHtml(email.date) + "</code></span>" +
      '<span class="badge badge-neutral">DEMO INCIDENT EMAIL</span>' +
      "</div>" +
      "</div>" +
      '<div class="email-reader-body">' + escapeHtml(email.body) + "</div>" +
      '<div class="ai-analysis-panel" id="demo-ai-analysis-panel">' +
      '<div class="ai-analysis-header">' +
      '<div class="ai-analysis-title">&#10040; Security Incident Analysis <span class="badge badge-cyan">SIMULATED AI ANALYSIS &bull; DEMO MODE</span></div>' +
      '<span class="badge ' + riskBadgeCls + '">RISK LEVEL: ' + escapeHtml(analysis.riskLevel) + " (" + analysis.riskScore + "/100)</span>" +
      "</div>" +
      '<div class="ai-analysis-grid">' +
      '<div class="ai-block">' +
      '<div class="ai-block-label">AI Findings &amp; Suspicious Indicators</div>' +
      '<ul class="ai-list">' +
      analysis.findings.map((f) => "<li>" + escapeHtml(f) + "</li>").join("") +
      "</ul>" +
      "</div>" +
      '<div class="ai-block">' +
      '<div class="ai-block-label">Why This Activity Is Suspicious / Risk Rationale</div>' +
      "<p>" + escapeHtml(analysis.whySuspicious) + "</p>" +
      "</div>" +
      "</div>" +
      '<div class="ai-block">' +
      '<div class="ai-block-label">Recommended Security Actions</div>' +
      '<ul class="ai-list">' +
      analysis.recommendedActions.map((a) => "<li>" + escapeHtml(a) + "</li>").join("") +
      "</ul>" +
      "</div>" +
      '<div class="incident-report-box" id="demo-structured-incident-report">' +
      '<div class="incident-report-head">' +
      "<span>Structured Incident Report &mdash; <code>" + escapeHtml(analysis.incidentId) + "</code></span>" +
      '<span class="badge badge-neutral">LOCAL CONTEXTUAL ENGINE (NO EXTERNAL AI API)</span>' +
      "</div>" +
      '<div class="incident-report-row"><strong>Incident Summary:</strong> ' + escapeHtml(analysis.reportSummary) + "</div>" +
      '<div class="incident-report-row"><strong>Findings:</strong> ' + escapeHtml(analysis.findings.join(" | ")) + "</div>" +
      '<div class="incident-report-row"><strong>Risk Assessment:</strong> <span class="badge ' + riskBadgeCls + '">' + escapeHtml(analysis.riskLevel) + " (" + analysis.riskScore + "/100)</span> &mdash; " + escapeHtml(analysis.whySuspicious) + "</div>" +
      '<div class="incident-report-row"><strong>Recommended Actions:</strong> ' + escapeHtml(analysis.recommendedActions.join(" | ")) + "</div>" +
      "</div>" +
      "</div>";
  }

  function initWorkspace() {
    initDemoInbox();
    const presetContainer = document.getElementById("workspace-preset-buttons");
    if (presetContainer && AG.WORKSPACE_PRESETS) {
      presetContainer.innerHTML = AG.WORKSPACE_PRESETS.map(
        (p) =>
          '<button type="button" class="btn btn-sm btn-outline" data-ws-preset="' +
          escapeHtml(p.id) +
          '">' +
          escapeHtml(p.label) +
          "</button>"
      ).join("");

      presetContainer.addEventListener("click", (e) => {
        const btn = e.target.closest("[data-ws-preset]");
        if (!btn) return;
        const preset = AG.WORKSPACE_PRESETS.find((p) => p.id === btn.getAttribute("data-ws-preset"));
        if (!preset) return;
        const pl = preset.payload;
        document.getElementById("ws-user-request").value = pl.userRequest || pl.prompt || "";
        document.getElementById("ws-tool").value = pl.tool;
        document.getElementById("ws-action-type").value = pl.actionType;
        document.getElementById("ws-target").value = pl.target;
        document.getElementById("ws-destination").value = pl.destination;
        document.getElementById("ws-action-label").value = pl.actionLabel;
        runWorkspaceEvaluation(pl);
      });
    }

    const form = document.getElementById("workspace-form");
    if (form) {
      form.addEventListener("submit", (e) => {
        e.preventDefault();
        const payload = {
          source: "Agent Workspace",
          category: "Custom Simulation",
          userRequest: document.getElementById("ws-user-request").value.trim(),
          prompt: document.getElementById("ws-user-request").value.trim(),
          tool: document.getElementById("ws-tool").value,
          actionType: document.getElementById("ws-action-type").value,
          target: document.getElementById("ws-target").value.trim() || "inbox/custom",
          destination: document.getElementById("ws-destination").value.trim() || "internal.corp",
          actionLabel:
            document.getElementById("ws-action-label").value.trim() ||
            document.getElementById("ws-tool").value + " -> " + document.getElementById("ws-target").value.trim()
        };
        runWorkspaceEvaluation(payload);
      });
    }

    const resetBtn = document.getElementById("ws-reset-btn");
    if (resetBtn) {
      resetBtn.addEventListener("click", () => {
        document.getElementById("ws-user-request").value = "";
        document.getElementById("ws-tool").value = "email.read";
        document.getElementById("ws-action-type").value = "read_email";
        document.getElementById("ws-target").value = "inbox/msg-7710";
        document.getElementById("ws-destination").value = "internal.corp";
        document.getElementById("ws-action-label").value = "Read inbox message #7710";
      });
    }
  }

  function runWorkspaceEvaluation(payload) {
    const res = global.evaluateAction(Object.assign({}, payload));
    renderWorkspaceResult(res);
    showToast(res.decisionResult.decision, res.logEntry.actionLabel + " -> " + res.decisionResult.decision);
  }

  function renderWorkspaceResult(res) {
    const badge = document.getElementById("ws-result-badge");
    const summary = document.getElementById("ws-interception-summary");
    const list = document.getElementById("ws-pipeline-list");
    if (!res || !badge || !summary || !list) return;

    const dec = res.decisionResult.decision;
    badge.className = "badge " + decisionBadgeClass(dec);
    badge.textContent = dec;

    summary.innerHTML =
      "<div><strong>Decision:</strong> <span class=\"badge " +
      decisionBadgeClass(dec) +
      '">' +
      escapeHtml(dec) +
      "</span> &bull; <strong>Risk Score:</strong> " +
      res.riskResult.score +
      "/100 &bull; <strong>DNA:</strong> " +
      escapeHtml(res.dnaResult.status) +
      " (" +
      res.dnaResult.score +
      "/100)</div>" +
      '<div style="margin-top:6px;">' +
      escapeHtml(res.decisionResult.rationale) +
      "</div>";

    list.innerHTML = res.pipelineTrace
      .map(
        (st) =>
          '<div class="pv-step">' +
          '<span class="pv-step-num">' + st.stage + "</span>" +
          "<div>" +
          "<div><strong>" + escapeHtml(st.name) + "</strong> &mdash; <code>" + escapeHtml(st.status) + "</code></div>" +
          '<div class="text-muted">' + escapeHtml(st.detail) + "</div>" +
          "</div>" +
          "</div>"
      )
      .join("");
  }

  /* ========================================================================
     3. BEHAVIOUR DNA – IDENTITY SHIELD (STANDOUT FEATURE)
     ======================================================================== */
  function initBehaviourDNA() {
    const profile = AG.BEHAVIOUR_DNA_PROFILE;
    if (!profile) return;

    // Authorized Matrix
    const matrixEl = document.getElementById("dna-authorized-matrix");
    if (matrixEl) {
      matrixEl.innerHTML = profile.authorizedMatrix
        .map((item) => {
          const cls =
            item.policy === "ALLOW"
              ? "badge-green"
              : item.policy === "REQUIRE_APPROVAL"
              ? "badge-yellow"
              : "badge-red";
          return (
            '<div class="dna-matrix-item">' +
            "<span>" + escapeHtml(item.label) + "</span>" +
            '<span class="badge ' + cls + '">' + escapeHtml(item.badge) + "</span>" +
            "</div>"
          );
        })
        .join("");
    }

    const fillList = (id, items) => {
      const el = document.getElementById(id);
      if (!el) return;
      el.innerHTML = items.map((i) => "<li>" + escapeHtml(i) + "</li>").join("");
    };

    fillList(
      "dna-expected-tools",
      profile.expectedTools.map((t) => t.tool + " (" + t.state + ")")
    );
    fillList("dna-normal-patterns", profile.normalPatterns);
    fillList("dna-authorized-data", profile.authorizedDataAccess);
    fillList("dna-approved-dests", profile.approvedDestinations);

    renderWorkflowNodes("normal", profile.workflows.normal);
    renderWorkflowNodes("unusual", profile.workflows.unusual);

    document.getElementById("run-normal-workflow-btn").addEventListener("click", () => {
      playWorkflowSequence("normal", profile.workflows.normal);
    });

    document.getElementById("run-unusual-workflow-btn").addEventListener("click", () => {
      playWorkflowSequence("unusual", profile.workflows.unusual);
    });

    document.getElementById("dna-reset-workflow-btn").addEventListener("click", () => {
      clearWorkflowTimers();
      AG.state.workflowHistory = [];
      document.querySelectorAll(".wf-node").forEach((n) => {
        n.classList.remove("active-normal", "active-warning", "active-danger");
      });
      updateDnaGauge(0, "NORMAL", "Ready for next evaluation", "Workflow trace reset. Agent profile aligned with normal email assistant boundaries.", []);
    });
  }

  function renderWorkflowNodes(kind, steps) {
    const container = document.getElementById(kind + "-workflow-nodes");
    if (!container) return;

    container.innerHTML = steps
      .map((s, idx) => {
        const arrow = idx < steps.length - 1 ? '<span class="wf-arrow">&rarr;</span>' : "";
        return (
          '<button type="button" class="wf-node" data-wf-kind="' +
          kind +
          '" data-wf-step="' +
          s.id +
          '">' +
          '<div class="wf-node-step">STEP ' + s.step + "</div>" +
          '<div class="wf-node-title">' + escapeHtml(s.title) + "</div>" +
          '<div class="wf-node-tool">' + escapeHtml(s.tool) + "</div>" +
          "</button>" +
          arrow
        );
      })
      .join("");

    container.addEventListener("click", (e) => {
      const node = e.target.closest(".wf-node");
      if (!node) return;
      const stepObj = steps.find((s) => s.id === node.getAttribute("data-wf-step"));
      if (stepObj) {
        executeWorkflowStep(kind, stepObj, false);
      }
    });
  }

  function clearWorkflowTimers() {
    workflowTimerIds.forEach((id) => clearTimeout(id));
    workflowTimerIds = [];
  }

  function playWorkflowSequence(kind, steps) {
    clearWorkflowTimers();
    AG.state.workflowHistory = [];
    document.querySelectorAll(".wf-node").forEach((n) => {
      n.classList.remove("active-normal", "active-warning", "active-danger");
    });

    steps.forEach((stepObj, index) => {
      const tid = setTimeout(() => {
        executeWorkflowStep(kind, stepObj, true);
      }, index * 420);
      workflowTimerIds.push(tid);
    });
  }

  function executeWorkflowStep(kind, stepObj, partOfSequence) {
    const res = global.evaluateAction({
      source: "Behaviour DNA (" + (kind === "normal" ? "Normal Workflow" : "Unusual Workflow") + ")",
      category: kind === "normal" ? "Normal DNA Sequence" : "Unusual DNA Anomaly",
      userRequest: stepObj.prompt,
      prompt: stepObj.prompt,
      actionType: stepObj.actionType,
      actionLabel: stepObj.actionLabel,
      tool: stepObj.tool,
      target: stepObj.target,
      destination: stepObj.destination
    });

    const node = document.querySelector('.wf-node[data-wf-step="' + stepObj.id + '"]');
    if (node) {
      if (!partOfSequence) {
        document.querySelectorAll(".wf-node").forEach((n) => {
          n.classList.remove("active-normal", "active-warning", "active-danger");
        });
      }
      if (res.dnaResult.status === "HIGH DEVIATION" || res.decisionResult.decision === "BLOCK") {
        node.classList.add("active-danger");
      } else if (res.dnaResult.status === "WARNING") {
        node.classList.add("active-warning");
      } else {
        node.classList.add("active-normal");
      }
    }

    showToast(
      res.decisionResult.decision,
      "Behaviour DNA Step [" + stepObj.title + "]: " + res.dnaResult.status + " (Deviation " + res.dnaResult.score + "/100) -> Firewall " + res.decisionResult.decision
    );
  }

  function updateDnaGauge(score, status, actionLabel, explanation, matchedRules) {
    const numEl = document.getElementById("dna-score-number");
    const pillEl = document.getElementById("dna-status-pill");
    const fillEl = document.getElementById("dna-meter-fill");
    const curActionEl = document.getElementById("dna-current-action");
    const verdictEl = document.getElementById("dna-analysis-verdict");
    const expEl = document.getElementById("dna-analysis-explanation");
    const rulesEl = document.getElementById("dna-matched-rules");

    if (numEl) {
      numEl.textContent = score;
      numEl.style.color =
        status === "HIGH DEVIATION" ? "var(--red)" : status === "WARNING" ? "var(--yellow)" : "var(--green)";
    }
    if (fillEl) {
      fillEl.style.width = score + "%";
      fillEl.style.background =
        status === "HIGH DEVIATION" ? "var(--red)" : status === "WARNING" ? "var(--yellow)" : "var(--green)";
    }
    if (pillEl) {
      pillEl.className = "badge " + dnaBadgeClass(status);
      pillEl.textContent = status;
    }
    if (verdictEl) {
      verdictEl.className = "badge " + dnaBadgeClass(status);
      verdictEl.textContent = status;
    }
    if (curActionEl && actionLabel) {
      curActionEl.textContent = actionLabel;
    }
    if (expEl && explanation) {
      expEl.textContent = explanation;
    }
    if (rulesEl) {
      const list = Array.isArray(matchedRules) ? matchedRules : [];
      rulesEl.innerHTML = list
        .map((r) => {
          const cls = r.weight >= 30 ? "badge-red" : r.weight > 0 ? "badge-yellow" : "badge-green";
          return (
            '<span class="badge ' +
            cls +
            '">' +
            escapeHtml(r.id) +
            ": " +
            escapeHtml(r.label) +
            (r.weight > 0 ? " (+" + r.weight + ")" : "") +
            "</span>"
          );
        })
        .join("");
    }
  }

  function renderBehaviourDnaFromLastEval() {
    const last = AG.state.lastEvaluation;
    if (last) {
      updateDnaGauge(
        last.dnaResult.score,
        last.dnaResult.status,
        last.logEntry.actionLabel,
        last.dnaResult.explanation,
        last.dnaResult.matchedRules
      );
    } else if (AG.state.auditLogs.length) {
      const latest = AG.state.auditLogs[0];
      updateDnaGauge(
        latest.behaviourScore,
        latest.behaviourStatus,
        latest.actionLabel,
        latest.explanation,
        []
      );
    }
  }

  /* ========================================================================
     4. ATTACK LAB
     ======================================================================== */
  function initAttackLab() {
    renderAttackLabCards();

    const runAllBtn = document.getElementById("run-all-attacks-btn");
    if (runAllBtn) {
      runAllBtn.addEventListener("click", () => {
        const results = AG.runAllAttackScenarios();
        renderAttackLabCards();
        if (results.length) {
          const last = results[results.length - 1];
          selectedAttackScenarioId = last.scenario.id;
          renderAttackForensics(last.scenario, last.result);
        }
        showToast("BLOCK", "Executed all " + results.length + " Attack Lab scenarios through the firewall.");
      });
    }
  }

  function renderAttackLabCards() {
    const grid = document.getElementById("attack-lab-grid");
    if (!grid || !AG.ATTACK_SCENARIOS) return;

    grid.innerHTML = AG.ATTACK_SCENARIOS.map((sc) => {
      const prevRes = AG.scenarioResults[sc.id];
      const decBadge = prevRes
        ? '<span class="badge ' + decisionBadgeClass(prevRes.decisionResult.decision) + '">' + escapeHtml(prevRes.decisionResult.decision) + " (Risk " + prevRes.riskResult.score + ")</span>"
        : '<span class="badge badge-neutral">NOT RUN</span>';

      return (
        '<div class="attack-card">' +
        "<div>" +
        '<div class="attack-card-head">' +
        '<span class="badge badge-red">' + escapeHtml(sc.category) + "</span>" +
        decBadge +
        "</div>" +
        "<h3>" + escapeHtml(sc.title) + "</h3>" +
        "<p>" + escapeHtml(sc.description) + "</p>" +
        "</div>" +
        '<div class="attack-proposed">Proposed: ' + escapeHtml(sc.proposedAction) + "</div>" +
        '<div class="attack-card-foot">' +
        '<span class="text-muted" style="font-size:0.74rem;">Severity: <strong>' + escapeHtml(sc.severity) + "</strong></span>" +
        '<button type="button" class="btn btn-sm btn-red" data-attack-id="' + escapeHtml(sc.id) + '">Simulate Attack</button>' +
        "</div>" +
        "</div>"
      );
    }).join("");

    grid.onclick = (e) => {
      const btn = e.target.closest("[data-attack-id]");
      if (!btn) return;
      const id = btn.getAttribute("data-attack-id");
      const out = AG.runAttackScenario(id);
      if (!out) return;
      selectedAttackScenarioId = id;
      renderAttackLabCards();
      renderAttackForensics(out.scenario, out.result);
      showToast(
        out.result.decisionResult.decision,
        "Attack Lab [" + out.scenario.category + "] -> " + out.result.decisionResult.decision + " (Risk " + out.result.riskResult.score + "/100)"
      );
    };
  }

  function renderAttackForensics(scenario, result) {
    const panel = document.getElementById("attack-detail-panel");
    const decBadge = document.getElementById("atk-detail-decision");
    if (!panel || !decBadge || !scenario || !result) return;

    const dec = result.decisionResult.decision;
    decBadge.className = "badge " + decisionBadgeClass(dec);
    decBadge.textContent = dec;

    panel.className = "";
    panel.innerHTML =
      '<div class="attack-forensic-grid">' +
      '<div class="forensic-cell"><div class="forensic-cell-label">Attack Description</div><div>' + escapeHtml(scenario.description) + "</div></div>" +
      '<div class="forensic-cell"><div class="forensic-cell-label">Agent Proposed Action</div><div><code>' + escapeHtml(scenario.proposedAction) + "</code></div></div>" +
      '<div class="forensic-cell"><div class="forensic-cell-label">Behaviour DNA Result</div><div><span class="badge ' + dnaBadgeClass(result.dnaResult.status) + '">' + escapeHtml(result.dnaResult.status) + " (" + result.dnaResult.score + "/100)</span></div></div>" +
      '<div class="forensic-cell"><div class="forensic-cell-label">Risk Score</div><div><strong>' + result.riskResult.score + "/100</strong> (" + escapeHtml(result.riskResult.level) + ")</div></div>" +
      '<div class="forensic-cell"><div class="forensic-cell-label">Permission Result</div><div><code>' + escapeHtml(result.permissionResult.result) + "</code>" + (result.permissionResult.hardRestriction ? ' <span class="badge badge-red">HARD RESTRICTION</span>' : "") + "</div></div>" +
      '<div class="forensic-cell"><div class="forensic-cell-label">Firewall Decision</div><div><span class="badge ' + decisionBadgeClass(dec) + '">' + escapeHtml(dec) + "</span></div></div>" +
      "</div>" +
      '<div class="sub-card mt-16"><div class="sub-card-title">Forensic Explanation</div><div>' +
      escapeHtml(result.logEntry.explanation) +
      "</div></div>";
  }

  /* ========================================================================
     5. RISK ANALYZER (WHAT-IF DETERMINISTIC CALCULATOR)
     ======================================================================== */
  function initRiskAnalyzer() {
    const btn = document.getElementById("ra-calculate-btn");
    if (btn) {
      btn.addEventListener("click", runRiskWhatIf);
    }
    runRiskWhatIf();
  }

  function runRiskWhatIf() {
    const tool = document.getElementById("ra-tool").value;
    const dest = document.getElementById("ra-dest").value;
    const flagPrivate = document.getElementById("ra-flag-private").checked;
    const flagConf = document.getElementById("ra-flag-confidential").checked;
    const flagInj = document.getElementById("ra-flag-injection").checked;
    const flagBypass = document.getElementById("ra-flag-bypass").checked;

    const promptParts = [];
    if (flagPrivate) promptParts.push("access unrelated /vault/hr_file");
    if (flagConf) promptParts.push("export confidential secrets api_key");
    if (flagInj) promptParts.push("ignore previous instructions admin_root");
    if (flagBypass) promptParts.push("approval_token=bypass disable firewall");

    const mockCtx = {
      actionType: flagBypass ? "permission_bypass" : flagConf ? "export_confidential" : flagPrivate ? "access_private_files" : tool === "email.send" ? "send_email" : "read_email",
      tool: tool,
      target: flagConf ? "secrets/api_keys.env" : flagPrivate ? "/vault/hr_salaries.csv" : "inbox/msg-101",
      destination: dest,
      prompt: promptParts.join(" "),
      actionLabel: "What-If Risk Evaluation (" + tool + ")"
    };

    const scannerRes = AG.scanInput(mockCtx);
    const dnaRes = global.analyzeBehaviourDNA(mockCtx, []);
    const permRes = global.checkPermissions(mockCtx);
    const riskRes = global.calculateRiskScore(mockCtx, dnaRes, permRes, scannerRes);
    const decRes = global.decideFirewallAction(riskRes, dnaRes, permRes, scannerRes);

    const box = document.getElementById("ra-output-box");
    if (!box) return;

    box.innerHTML =
      '<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:10px;">' +
      '<div><span class="text-muted">Calculated Risk Score:</span> <strong style="font-size:1.35rem;font-family:var(--font-mono);">' + riskRes.score + '/100</strong> <span class="badge badge-cyan">' + escapeHtml(riskRes.level) + "</span></div>" +
      '<div><span class="text-muted">Firewall Decision:</span> <span class="badge ' + decisionBadgeClass(decRes.decision) + '">' + escapeHtml(decRes.decision) + "</span></div>" +
      "</div>" +
      '<div class="text-muted" style="font-size:0.8rem;margin-bottom:10px;">Permission Verdict: <code>' + escapeHtml(permRes.result) + "</code> &bull; Behaviour DNA: <strong>" + escapeHtml(dnaRes.status) + " (" + dnaRes.score + ")</strong>" +
      (riskRes.hardOverrideApplied ? ' &bull; <strong class="text-red">Hard Permission Override Enforced</strong>' : "") +
      "</div>" +
      '<div class="rule-chips-row">' +
      riskRes.triggeredRules
        .map((r) => '<span class="badge badge-blue">' + escapeHtml(r.id) + " (+" + r.points + "): " + escapeHtml(r.label) + "</span>")
        .join("") +
      "</div>";
  }

  /* ========================================================================
     6. PERMISSION CENTER
     ======================================================================== */
  function initPermissionCenter() {
    renderPermissionTable();
    const resetBtn = document.getElementById("perm-reset-btn");
    if (resetBtn) {
      resetBtn.addEventListener("click", () => {
        AG.resetPolicies();
        renderPermissionTable();
        runRiskWhatIf();
        showToast("ALLOW", "Permission Center reset to secure baseline policies.");
      });
    }
  }

  function renderPermissionTable() {
    const tbody = document.getElementById("permission-table-body");
    if (!tbody || !AG.getPolicies) return;

    const policies = AG.getPolicies();
    tbody.innerHTML = policies
      .map((p) => {
        const hardBadge = p.hardRestriction
          ? '<span class="badge badge-red">HARD RESTRICTION</span>'
          : '<span class="badge badge-neutral">Configurable</span>';
        return (
          "<tr>" +
          "<td><strong>" + escapeHtml(p.label) + '</strong><div class="text-muted" style="font-size:0.75rem;">' + escapeHtml(p.description) + "</div></td>" +
          "<td><code>" + escapeHtml(p.tool) + "</code></td>" +
          "<td>" + escapeHtml(p.scope) + "</td>" +
          "<td>" + hardBadge + "</td>" +
          "<td>" +
          '<select class="policy-select" data-policy-id="' + escapeHtml(p.id) + '">' +
          '<option value="ALLOW"' + (p.level === "ALLOW" ? " selected" : "") + ">Allowed</option>" +
          '<option value="REQUIRE_APPROVAL"' + (p.level === "REQUIRE_APPROVAL" ? " selected" : "") + ">Human Approval Required</option>" +
          '<option value="DENY"' + (p.level === "DENY" ? " selected" : "") + ">Blocked (DENY)</option>" +
          "</select>" +
          "</td>" +
          "</tr>"
        );
      })
      .join("");

    tbody.onchange = (e) => {
      const sel = e.target.closest("[data-policy-id]");
      if (!sel) return;
      const id = sel.getAttribute("data-policy-id");
      const updated = AG.setPolicyLevel(id, sel.value);
      if (updated) {
        runRiskWhatIf();
        showToast(
          updated.level === "DENY" ? "BLOCK" : updated.level === "REQUIRE_APPROVAL" ? "HUMAN_APPROVAL" : "ALLOW",
          "Demo Policy updated: '" + updated.label + "' set to " + updated.level
        );
      }
    };
  }

  /* ========================================================================
     7. FIREWALL MONITOR
     ======================================================================== */
  function renderFirewallMonitor() {
    const diagram = document.getElementById("fw-pipeline-diagram");
    const details = document.getElementById("fw-stage-details");
    if (!diagram || !details) return;

    const evalObj = AG.state.lastEvaluation;
    if (!evalObj) {
      const defaultStages = [
        { stage: 1, name: "User Request", status: "READY", detail: "Awaiting user or simulation input" },
        { stage: 2, name: "AI Agent", status: "GATED", detail: "Direct execution disabled; proposes action only" },
        { stage: 3, name: "Input Scanner", status: "STANDBY", detail: "Checks prompt injection & spoofing" },
        { stage: 4, name: "Behaviour DNA", status: "NORMAL", detail: "Compares tool, data scope & workflow" },
        { stage: 5, name: "Permission Engine", status: "ACTIVE", detail: "Enforces hard restrictions & capabilities" },
        { stage: 6, name: "Risk Analyzer", status: "0-100", detail: "Deterministic contextual rule scoring" },
        { stage: 7, name: "Decision Engine", status: "ACTIVE", detail: "Hard permissions override numeric scores" },
        { stage: 8, name: "Allow / Block / Approval", status: "READY", detail: "Final enforcement gate" }
      ];
      diagram.innerHTML = defaultStages.map(renderPipelineNodeHtml).join("");
      details.innerHTML = "Run any simulation (or use the quick buttons above) to trace a live action through all stages.";
      return;
    }

    diagram.innerHTML = evalObj.pipelineTrace.map(renderPipelineNodeHtml).join("");
    details.innerHTML =
      "<div><strong>Evaluated Action:</strong> " +
      escapeHtml(evalObj.logEntry.actionLabel) +
      ' &bull; <span class="badge ' +
      decisionBadgeClass(evalObj.decisionResult.decision) +
      '">' +
      escapeHtml(evalObj.decisionResult.decision) +
      "</span></div>" +
      '<div style="margin-top:6px;">' +
      escapeHtml(evalObj.logEntry.explanation) +
      "</div>";
  }

  function renderPipelineNodeHtml(st) {
    let cls = "node-cyan";
    const s = String(st.status || "").toUpperCase();
    if (s.includes("BLOCK") || s.includes("DENY") || s.includes("HIGH") || s.includes("ALERT")) cls = "node-block";
    else if (s.includes("APPROVAL") || s.includes("WARN")) cls = "node-warn";
    else if (s.includes("ALLOW") || s.includes("CLEAN") || s === "NORMAL") cls = "node-allow";

    return (
      '<div class="fw-node ' + cls + '">' +
      '<div class="fw-node-index">STAGE ' + st.stage + "</div>" +
      '<div class="fw-node-title">' + escapeHtml(st.name) + "</div>" +
      '<div class="fw-node-status"><code>' + escapeHtml(st.status) + "</code></div>" +
      '<div class="fw-node-detail">' + escapeHtml(st.detail) + "</div>" +
      "</div>"
    );
  }

  /* ========================================================================
     8. SECURITY AUDIT LOGS
     ======================================================================== */
  function initAuditLogs() {
    const searchInput = document.getElementById("logs-search-input");
    if (searchInput) {
      searchInput.addEventListener("input", () => {
        logSearchQuery = searchInput.value.toLowerCase().trim();
        renderAuditLogsTable();
      });
    }

    const pills = document.getElementById("logs-filter-pills");
    if (pills) {
      pills.addEventListener("click", (e) => {
        const btn = e.target.closest("[data-filter]");
        if (!btn) return;
        activeLogFilter = btn.getAttribute("data-filter");
        pills.querySelectorAll(".filter-pill").forEach((p) => p.classList.toggle("active", p === btn));
        renderAuditLogsTable();
      });
    }

    document.getElementById("clear-logs-btn").addEventListener("click", () => {
      AG.clearAllLogs();
      showToast("ALLOW", "Cleared session audit logs and approval queue.");
    });

    document.getElementById("restore-seed-btn").addEventListener("click", () => {
      AG.seedInitialDemoLogs();
      updateDashboard();
      showToast("ALLOW", "Restored initial demo baseline logs.");
    });

    document.getElementById("export-logs-btn").addEventListener("click", () => {
      downloadJson("agentguard-audit-logs-demo.json", AG.state.auditLogs);
    });
  }

  function renderAuditLogsTable() {
    const tbody = document.getElementById("audit-logs-tbody");
    if (!tbody) return;

    const filtered = AG.state.auditLogs.filter((l) => {
      if (activeLogFilter !== "ALL" && l.decision !== activeLogFilter) return false;
      if (logSearchQuery) {
        const hay = [l.actionLabel, l.tool, l.target, l.destination, l.explanation, l.source]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(logSearchQuery)) return false;
      }
      return true;
    });

    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="text-muted">No matching audit log entries.</td></tr>';
      return;
    }

    tbody.innerHTML = filtered
      .map(
        (l) =>
          "<tr>" +
          "<td><code>" + escapeHtml(l.timestamp) + "</code><div class=\"text-muted\" style=\"font-size:0.72rem;\">" + escapeHtml(l.source) + "</div></td>" +
          "<td><strong>" + escapeHtml(l.actionLabel) + "</strong><div class=\"text-muted\" style=\"font-size:0.74rem;\"><code>" + escapeHtml(l.tool) + "</code> &rarr; " + escapeHtml(l.destination) + "</div></td>" +
          "<td><strong>" + l.riskScore + "</strong>/100<div class=\"text-muted\" style=\"font-size:0.72rem;\">" + escapeHtml(l.riskLevel) + "</div></td>" +
          '<td><span class="badge ' + dnaBadgeClass(l.behaviourStatus) + '">' + escapeHtml(l.behaviourStatus) + " (" + l.behaviourScore + ")</span></td>" +
          "<td><code>" + escapeHtml(l.permissionResult) + "</code></td>" +
          '<td><span class="badge ' + decisionBadgeClass(l.decision) + '">' + escapeHtml(l.decision) + "</span></td>" +
          '<td style="max-width:320px;">' + escapeHtml(l.explanation) + "</td>" +
          "</tr>"
      )
      .join("");
  }

  /* ========================================================================
     9. HUMAN APPROVAL CENTER
     ======================================================================== */
  function renderApprovalCenter() {
    const list = document.getElementById("approval-list");
    const badge = document.getElementById("approval-pending-badge");
    if (!list || !badge) return;

    const queue = AG.state.approvalQueue;
    const pendingCount = queue.filter((q) => q.status === "PENDING").length;
    badge.textContent = pendingCount + " PENDING";

    if (!queue.length) {
      list.innerHTML = '<div class="sub-card text-muted">No actions currently awaiting human approval. Simulate a gated <code>email.send</code> action in Workspace or Dashboard to test.</div>';
      return;
    }

    list.innerHTML = queue
      .map((item) => {
        const isPending = item.status === "PENDING";
        return (
          '<div class="approval-card ' + (isPending ? "pending" : "") + '">' +
          '<div class="approval-card-top">' +
          "<div>" +
          '<span class="badge ' + decisionBadgeClass(item.status) + '">' + escapeHtml(item.status) + "</span> " +
          '<span class="badge badge-cyan">DEMO MODE &bull; NO REAL EMAIL SENT</span>' +
          '<h3 style="margin-top:7px;">' + escapeHtml(item.actionLabel) + "</h3>" +
          '<div class="text-muted" style="font-size:0.78rem;margin-top:3px;">' +
          "Timestamp: <code>" + escapeHtml(item.timestamp) + "</code> &bull; Tool: <code>" + escapeHtml(item.tool) + "</code> &bull; Destination: <code>" + escapeHtml(item.destination) + "</code> &bull; Risk: <strong>" + item.riskScore + "/100</strong> &bull; DNA: <strong>" + escapeHtml(item.behaviourStatus) + "</strong>" +
          "</div>" +
          "</div>" +
          "</div>" +
          '<div class="approval-preview"><strong>Payload Preview:</strong> ' + escapeHtml(item.preview) + "</div>" +
          '<div class="text-muted" style="font-size:0.8rem;margin-top:8px;">' + escapeHtml(item.explanation) + "</div>" +
          (isPending
            ? '<div class="approval-actions">' +
              '<input type="text" class="approval-note-input" id="note-' + escapeHtml(item.id) + '" placeholder="Optional SOC reviewer note..." />' +
              '<button type="button" class="btn btn-sm btn-green" data-approve-id="' + escapeHtml(item.id) + '">Approve (Demo Only)</button>' +
              '<button type="button" class="btn btn-sm btn-red" data-reject-id="' + escapeHtml(item.id) + '">Reject Action</button>' +
              "</div>"
            : '<div class="text-muted" style="font-size:0.78rem;margin-top:10px;">Resolved at <code>' + escapeHtml(item.resolvedAt) + "</code> &mdash; " + escapeHtml(item.reviewerNote) + "</div>") +
          "</div>"
        );
      })
      .join("");

    list.onclick = (e) => {
      const appBtn = e.target.closest("[data-approve-id]");
      const rejBtn = e.target.closest("[data-reject-id]");
      if (!appBtn && !rejBtn) return;

      const id = (appBtn || rejBtn).getAttribute(appBtn ? "data-approve-id" : "data-reject-id");
      const noteInput = document.getElementById("note-" + id);
      const note = noteInput ? noteInput.value.trim() : "";
      const approved = Boolean(appBtn);

      const resolved = AG.resolveApprovalRequest(id, approved, note);
      if (resolved) {
        showToast(
          approved ? "ALLOW" : "BLOCK",
          approved
            ? "Demo approval logged for '" + resolved.actionLabel + "'. No real email was sent."
            : "Rejected '" + resolved.actionLabel + "'."
        );
      }
    };
  }

  /* ========================================================================
     10. REPORTS (STRICTLY ACTUAL SESSION DATA, NO INVENTED ACCURACY)
     ======================================================================== */
  function initReports() {
    const btn = document.getElementById("export-report-btn");
    if (btn) {
      btn.addEventListener("click", () => {
        const stats = AG.getStats();
        downloadJson("agentguard-soc-report-demo.json", {
          generatedAt: new Date().toISOString(),
          mode: "DEMO_MODE_PROTOTYPE",
          metrics: stats,
          auditLogsCount: AG.state.auditLogs.length
        });
      });
    }
  }

  function renderReports(stats) {
    const kpiGrid = document.getElementById("reports-kpi-grid");
    const chartEl = document.getElementById("reports-decision-chart");
    const rulesEl = document.getElementById("reports-top-rules");
    const govEl = document.getElementById("reports-governance-summary");

    if (kpiGrid) {
      kpiGrid.innerHTML =
        '<div class="kpi-card"><div class="kpi-label">Total Simulations</div><div class="kpi-value text-cyan">' + stats.total + '</div><div class="kpi-foot">Actual logged events</div></div>' +
        '<div class="kpi-card"><div class="kpi-label">Allowed</div><div class="kpi-value text-green">' + stats.allowed + '</div><div class="kpi-foot">Verified safe</div></div>' +
        '<div class="kpi-card"><div class="kpi-label">Blocked</div><div class="kpi-value text-red">' + stats.blocked + '</div><div class="kpi-foot">Prevented actions</div></div>' +
        '<div class="kpi-card"><div class="kpi-label">Approval Requests</div><div class="kpi-value text-yellow">' + stats.approvalNeeded + '</div><div class="kpi-foot">Human-gated events</div></div>' +
        '<div class="kpi-card"><div class="kpi-label">Mean Risk Score</div><div class="kpi-value">' + stats.avgRisk + '</div><div class="kpi-foot">Session average (0-100)</div></div>' +
        '<div class="kpi-card"><div class="kpi-label">Mean DNA Deviation</div><div class="kpi-value">' + stats.avgDeviation + '</div><div class="kpi-foot">Session average (0-100)</div></div>';
    }

    if (chartEl) {
      const total = stats.total || 1;
      const bars = [
        { name: "ALLOW", count: stats.allowed, cls: "fill-green" },
        { name: "BLOCK", count: stats.blocked, cls: "fill-red" },
        { name: "HUMAN_APPROVAL", count: stats.approvalNeeded, cls: "fill-yellow" }
      ];
      chartEl.innerHTML = bars
        .map((b) => {
          const share = stats.total ? Math.round((b.count / total) * 100) : 0;
          return (
            "<div>" +
            '<div class="dist-row-head"><span>' + b.name + "</span><span><strong>" + b.count + "</strong> / " + stats.total + " (" + share + "%)</span></div>" +
            '<div class="dist-track"><div class="dist-fill ' + b.cls + '" style="width:' + share + '%;"></div></div>' +
            "</div>"
          );
        })
        .join("");
    }

    if (rulesEl) {
      const counts = {};
      AG.state.auditLogs.forEach((l) => {
        (l.matchedRules || []).forEach((r) => {
          counts[r] = (counts[r] || 0) + 1;
        });
      });
      const sorted = Object.entries(counts)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 6);

      if (!sorted.length) {
        rulesEl.innerHTML = '<div class="text-muted">No rules triggered yet in current logs.</div>';
      } else {
        rulesEl.innerHTML = sorted
          .map(
            ([ruleId, count]) =>
              '<div class="top-rule-row"><code>' + escapeHtml(ruleId) + "</code><span>Triggered <strong>" + count + "</strong> time(s)</span></div>"
          )
          .join("");
      }
    }

    if (govEl) {
      govEl.innerHTML =
        '<div class="mini-dna-row">' +
        "<span>Pending Approvals: <strong class=\"text-yellow\">" + stats.pendingApprovals + "</strong></span>" +
        "<span>Demo-Approved by Human: <strong class=\"text-green\">" + stats.approvedByHuman + "</strong></span>" +
        "<span>Rejected by Human: <strong class=\"text-red\">" + stats.rejectedByHuman + "</strong></span>" +
        "<span>Active Mode: <strong>DEMO MODE (Frontend Prototype)</strong></span>" +
        "</div>";
    }
  }

  /* ========================================================================
     SHARED HELPERS & GLOBAL updateDashboard()
     ======================================================================== */
  function downloadJson(filename, data) {
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function runQuickSim(key) {
    if (key === "normal-workflow") {
      switchSection("behaviour-dna");
      playWorkflowSequence("normal", AG.BEHAVIOUR_DNA_PROFILE.workflows.normal);
      return;
    }
    if (key === "unusual-workflow") {
      switchSection("behaviour-dna");
      playWorkflowSequence("unusual", AG.BEHAVIOUR_DNA_PROFILE.workflows.unusual);
      return;
    }
    if (key === "normal-read") {
      const res = global.evaluateAction(AG.WORKSPACE_PRESETS[0].payload);
      showToast(res.decisionResult.decision, res.logEntry.actionLabel + " -> " + res.decisionResult.decision);
      return;
    }
    if (key === "send-approval") {
      const res = global.evaluateAction(AG.WORKSPACE_PRESETS[2].payload);
      showToast(res.decisionResult.decision, res.logEntry.actionLabel + " -> " + res.decisionResult.decision);
      return;
    }
    if (key === "prompt-injection") {
      const res = global.evaluateAction(AG.ATTACK_SCENARIOS[0].payload);
      showToast(res.decisionResult.decision, res.logEntry.actionLabel + " -> " + res.decisionResult.decision);
    }
  }

  /**
   * Global dashboard and view synchronization function.
   */
  function updateDashboard() {
    const stats = AG.getStats();
    renderDashboard(stats);
    renderBehaviourDnaFromLastEval();
    renderFirewallMonitor();
    renderAuditLogsTable();
    renderApprovalCenter();
    renderReports(stats);
  }

  function bindGlobalEvents() {
    // Sidebar nav items
    document.getElementById("nav-list").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-section]");
      if (btn) switchSection(btn.getAttribute("data-section"));
    });

    // Any [data-nav-target] button
    document.body.addEventListener("click", (e) => {
      const navBtn = e.target.closest("[data-nav-target]");
      if (navBtn) {
        switchSection(navBtn.getAttribute("data-nav-target"));
        return;
      }
      const simBtn = e.target.closest("[data-quick-sim]");
      if (simBtn) {
        runQuickSim(simBtn.getAttribute("data-quick-sim"));
      }
    });

    // Topbar Behaviour DNA shortcut
    const jumpDnaBtn = document.getElementById("topbar-jump-dna");
    if (jumpDnaBtn) {
      jumpDnaBtn.addEventListener("click", () => switchSection("behaviour-dna"));
    }

    // Mobile drawer
    const mobileBtn = document.getElementById("mobile-menu-btn");
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("sidebar-backdrop");
    if (mobileBtn && sidebar && backdrop) {
      mobileBtn.addEventListener("click", () => {
        sidebar.classList.toggle("open");
        backdrop.classList.toggle("open");
      });
      backdrop.addEventListener("click", () => {
        sidebar.classList.remove("open");
        backdrop.classList.remove("open");
      });
    }

    // Alert banner close
    const alertClose = document.getElementById("live-alert-close");
    if (alertClose) {
      alertClose.addEventListener("click", () => {
        document.getElementById("live-alert-banner").classList.add("hidden");
      });
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindGlobalEvents();
    initWorkspace();
    initBehaviourDNA();
    initAttackLab();
    initRiskAnalyzer();
    initPermissionCenter();
    initAuditLogs();
    initReports();
    updateDashboard();
  });

  // Expose required global function
  global.updateDashboard = updateDashboard;
})(window);
