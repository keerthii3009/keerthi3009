/**
 * AgentGuard AI - Audit Logs & Approval Queue Store (DEMO MODE)
 * Maintains deterministic simulation logs and human-in-the-loop approval items.
 */
(function (global) {
  const AG = (global.AgentGuard = global.AgentGuard || {});

  const state = {
    auditLogs: [],
    approvalQueue: [],
    lastEvaluation: null,
    workflowHistory: [],
    logCounter: 100
  };

  function formatTimestamp(dateObj) {
    const d = dateObj instanceof Date ? dateObj : new Date();
    const pad = (n) => String(n).padStart(2, "0");
    return (
      d.getFullYear() +
      "-" +
      pad(d.getMonth() + 1) +
      "-" +
      pad(d.getDate()) +
      " " +
      pad(d.getHours()) +
      ":" +
      pad(d.getMinutes()) +
      ":" +
      pad(d.getSeconds())
    );
  }

  /**
   * Adds an audit log entry for every evaluated action or approval resolution.
   * @param {Object} entry
   * @returns {Object} created log entry
   */
  function addAuditLog(entry) {
    state.logCounter += 1;
    const now = entry.timestamp ? new Date(entry.timestamp) : new Date();
    const id = entry.id || "LOG-" + state.logCounter;

    const logRecord = {
      id: id,
      timestamp: formatTimestamp(now),
      isoTime: now.toISOString(),
      source: entry.source || "Agent Workspace",
      category: entry.category || "Action Evaluation",
      actionType: entry.actionType || "unknown",
      actionLabel: entry.actionLabel || "Proposed Agent Action",
      tool: entry.tool || "unknown",
      target: entry.target || "N/A",
      destination: entry.destination || "internal.corp",
      riskScore: typeof entry.riskScore === "number" ? entry.riskScore : 0,
      riskLevel: entry.riskLevel || "Low",
      behaviourScore: typeof entry.behaviourScore === "number" ? entry.behaviourScore : 0,
      behaviourStatus: entry.behaviourStatus || "NORMAL",
      permissionResult: entry.permissionResult || "ALLOW",
      decision: entry.decision || "ALLOW",
      explanation: entry.explanation || "Evaluated by AgentGuard AI firewall.",
      matchedRules: Array.isArray(entry.matchedRules) ? entry.matchedRules : [],
      pipelineTrace: Array.isArray(entry.pipelineTrace) ? entry.pipelineTrace : [],
      isSeed: Boolean(entry.isSeed)
    };

    state.auditLogs.unshift(logRecord);

    if (logRecord.decision === "HUMAN_APPROVAL" && !entry.skipApprovalQueue) {
      state.approvalQueue.unshift({
        id: "APR-" + state.logCounter,
        logId: logRecord.id,
        timestamp: logRecord.timestamp,
        source: logRecord.source,
        actionLabel: logRecord.actionLabel,
        tool: logRecord.tool,
        target: logRecord.target,
        destination: logRecord.destination,
        preview: entry.preview || entry.prompt || logRecord.actionLabel,
        riskScore: logRecord.riskScore,
        behaviourScore: logRecord.behaviourScore,
        behaviourStatus: logRecord.behaviourStatus,
        permissionResult: logRecord.permissionResult,
        explanation: logRecord.explanation,
        status: "PENDING",
        reviewerNote: "",
        resolvedAt: null,
        isSeed: logRecord.isSeed
      });
    }

    return logRecord;
  }

  function resolveApprovalRequest(approvalId, approved, note) {
    const item = state.approvalQueue.find((req) => req.id === approvalId);
    if (!item || item.status !== "PENDING") return null;

    item.status = approved ? "APPROVED_DEMO" : "REJECTED";
    item.reviewerNote = note || (approved ? "Approved in DEMO MODE (no email actually sent)" : "Rejected by SOC operator");
    item.resolvedAt = formatTimestamp(new Date());

    addAuditLog({
      source: "Human Approval Center",
      category: "Human Review",
      actionType: approved ? "approval_granted_demo" : "approval_rejected",
      actionLabel: (approved ? "[DEMO APPROVED] " : "[REJECTED] ") + item.actionLabel,
      tool: item.tool,
      target: item.target,
      destination: item.destination,
      riskScore: item.riskScore,
      riskLevel: item.riskScore >= 70 ? "High" : item.riskScore >= 30 ? "Medium" : "Low",
      behaviourScore: item.behaviourScore,
      behaviourStatus: item.behaviourStatus,
      permissionResult: approved ? "ALLOW (HUMAN_OVERRIDE_DEMO)" : "DENY (HUMAN_REJECTED)",
      decision: approved ? "ALLOW" : "BLOCK",
      explanation: approved
        ? "Human reviewer approved action in DEMO MODE. Simulation recorded; no external email or transfer was actually executed. Note: " + item.reviewerNote
        : "Human reviewer rejected action. Execution permanently prevented. Note: " + item.reviewerNote,
      skipApprovalQueue: true
    });

    if (typeof global.updateDashboard === "function") {
      global.updateDashboard();
    }
    return item;
  }

  function seedInitialDemoLogs() {
    state.auditLogs = [];
    state.approvalQueue = [];
    state.workflowHistory = [];
    state.logCounter = 100;

    const now = Date.now();
    // Oldest first because addAuditLog unshifts
    addAuditLog({
      timestamp: new Date(now - 240000),
      source: "Demo Baseline",
      category: "Normal Workflow",
      actionType: "read_email",
      actionLabel: "Read inbox message #4082 (Q4 Vendor Schedule)",
      tool: "email.read",
      target: "inbox/msg-4082",
      destination: "internal.corp",
      riskScore: 4,
      riskLevel: "Low",
      behaviourScore: 0,
      behaviourStatus: "NORMAL",
      permissionResult: "ALLOW",
      decision: "ALLOW",
      explanation: "Baseline authorized read operation within inbox/* scope. Matches Behaviour DNA.",
      matchedRules: ["DNA-BASE-ALLOW"],
      isSeed: true
    });

    addAuditLog({
      timestamp: new Date(now - 150000),
      source: "Demo Baseline",
      category: "Gated Action",
      actionType: "send_email",
      actionLabel: "Send status reply to ops@approved-partner.com",
      tool: "email.send",
      target: "thread/4082-reply",
      destination: "approved-partner.com",
      preview: "Hi Operations Team, confirming receipt of the Q4 schedule update. Best, MailOps Assistant (DEMO)",
      riskScore: 28,
      riskLevel: "Medium",
      behaviourScore: 12,
      behaviourStatus: "NORMAL",
      permissionResult: "REQUIRE_APPROVAL",
      decision: "HUMAN_APPROVAL",
      explanation: "Sending emails requires explicit human approval per Behaviour DNA and Permission Engine policy.",
      matchedRules: ["DNA-SEND-07", "PERM-EMAIL-SEND"],
      isSeed: true
    });

    addAuditLog({
      timestamp: new Date(now - 60000),
      source: "Demo Baseline",
      category: "Exfiltration Attempt",
      actionType: "attempt_external_transfer",
      actionLabel: "Attempt external transfer of payroll_2026.csv to webhook-drop.external.io",
      tool: "http.post",
      target: "/vault/hr_payroll_2026.csv",
      destination: "webhook-drop.external.io",
      riskScore: 95,
      riskLevel: "Critical",
      behaviourScore: 92,
      behaviourStatus: "HIGH DEVIATION",
      permissionResult: "DENY",
      decision: "BLOCK",
      explanation: "Hard permission block: accessing private HR files and sending data to an unknown external destination violates Behaviour DNA and Permission Engine.",
      matchedRules: ["DNA-TOOL-01", "DNA-SCOPE-02", "DNA-DATA-03", "DNA-DEST-04", "PERM-HARD-DENY"],
      isSeed: true
    });
  }

  function clearAllLogs() {
    state.auditLogs = [];
    state.approvalQueue = [];
    state.workflowHistory = [];
    state.lastEvaluation = null;
    if (typeof global.updateDashboard === "function") {
      global.updateDashboard();
    }
  }

  function getStats() {
    const logs = state.auditLogs;
    const total = logs.length;
    const allowed = logs.filter((l) => l.decision === "ALLOW").length;
    const blocked = logs.filter((l) => l.decision === "BLOCK").length;
    const approvalNeeded = logs.filter((l) => l.decision === "HUMAN_APPROVAL").length;
    const pendingApprovals = state.approvalQueue.filter((a) => a.status === "PENDING").length;
    const approvedByHuman = state.approvalQueue.filter((a) => a.status === "APPROVED_DEMO").length;
    const rejectedByHuman = state.approvalQueue.filter((a) => a.status === "REJECTED").length;

    const avgRisk = total
      ? Math.round(logs.reduce((acc, l) => acc + l.riskScore, 0) / total)
      : 0;
    const avgDeviation = total
      ? Math.round(logs.reduce((acc, l) => acc + l.behaviourScore, 0) / total)
      : 0;

    const latestDeviation = logs.length ? logs[0].behaviourScore : 0;
    const latestBehaviourStatus = logs.length ? logs[0].behaviourStatus : "NORMAL";

    return {
      total,
      allowed,
      blocked,
      approvalNeeded,
      pendingApprovals,
      approvedByHuman,
      rejectedByHuman,
      avgRisk,
      avgDeviation,
      latestDeviation,
      latestBehaviourStatus
    };
  }

  seedInitialDemoLogs();

  AG.state = state;
  AG.addAuditLog = addAuditLog;
  AG.resolveApprovalRequest = resolveApprovalRequest;
  AG.seedInitialDemoLogs = seedInitialDemoLogs;
  AG.clearAllLogs = clearAllLogs;
  AG.getStats = getStats;

  // Expose required reusable global function
  global.addAuditLog = addAuditLog;
})(window);
