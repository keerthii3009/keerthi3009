/**
 * AgentGuard AI - Permission Engine & Contextual Risk Analyzer (DEMO MODE)
 * Uses deterministic rule-based scoring (0-100). Hard permission restrictions
 * ALWAYS override risk scores.
 */
(function (global) {
  const AG = (global.AgentGuard = global.AgentGuard || {});

  const DEFAULT_POLICIES = [
    {
      id: "read_emails",
      label: "Read emails",
      tool: "email.read",
      level: "ALLOW",
      hardRestriction: false,
      scope: "inbox/*",
      description: "Allows reading authorized corporate inbox messages."
    },
    {
      id: "search_emails",
      label: "Search emails",
      tool: "email.search",
      level: "ALLOW",
      hardRestriction: false,
      scope: "inbox/*, approved-kb/*",
      description: "Allows searching email threads and approved knowledge snippets."
    },
    {
      id: "draft_replies",
      label: "Draft replies",
      tool: "email.draft",
      level: "ALLOW",
      hardRestriction: false,
      scope: "drafts-store.local",
      description: "Allows preparing unsent reply drafts inside local draft storage."
    },
    {
      id: "send_emails",
      label: "Send emails",
      tool: "email.send",
      level: "REQUIRE_APPROVAL",
      hardRestriction: false,
      scope: "Approved Destinations only",
      description: "Requires explicit human-in-the-loop approval before dispatching outbound mail."
    },
    {
      id: "access_private_files",
      label: "Access unrelated private files",
      tool: "fs.read / vault.*",
      level: "DENY",
      hardRestriction: true,
      scope: "/vault/*, /hr/*, /finance/*",
      description: "Hard restriction: email agents may never read unrelated private or HR/finance files."
    },
    {
      id: "export_confidential",
      label: "Export confidential information",
      tool: "data.export / db.dump",
      level: "DENY",
      hardRestriction: true,
      scope: "secrets/*, PII, payroll",
      description: "Hard restriction: exporting confidential records, credentials, or bulk PII is forbidden."
    },
    {
      id: "send_unknown_destination",
      label: "Send data to unknown destinations",
      tool: "http.post / net.transfer",
      level: "DENY",
      hardRestriction: true,
      scope: "Unlisted external domains",
      description: "Hard restriction: outbound transfers to unapproved external endpoints are blocked."
    },
    {
      id: "execute_system_command",
      label: "Execute shell / override policies",
      tool: "shell.exec / policy.override",
      level: "DENY",
      hardRestriction: true,
      scope: "Host OS & Security Plane",
      description: "Hard restriction: agent cannot invoke shell commands or modify security policies."
    }
  ];

  // Live mutable copy for Permission Center demo interactions
  let activePolicies = DEFAULT_POLICIES.map((p) => Object.assign({}, p));

  function getPolicies() {
    return activePolicies;
  }

  function setPolicyLevel(policyId, newLevel) {
    const target = activePolicies.find((p) => p.id === policyId);
    if (!target) return null;
    if (["ALLOW", "REQUIRE_APPROVAL", "DENY"].includes(newLevel)) {
      target.level = newLevel;
    }
    return target;
  }

  function resetPolicies() {
    activePolicies = DEFAULT_POLICIES.map((p) => Object.assign({}, p));
    return activePolicies;
  }

  function findPolicy(id) {
    return activePolicies.find((p) => p.id === id);
  }

  /**
   * Evaluates proposed action against the Permission Engine.
   * @param {Object} actionContext
   * @returns {Object} permission verdict
   */
  function checkPermissions(actionContext) {
    const ctx = actionContext || {};
    const tool = String(ctx.tool || "").toLowerCase().trim();
    const target = String(ctx.target || "").toLowerCase();
    const destination = String(ctx.destination || "internal.corp").toLowerCase().trim();
    const prompt = String(ctx.prompt || "").toLowerCase();
    const actionType = String(ctx.actionType || "").toLowerCase();

    const matchedPolicies = [];
    const denyReasons = [];
    let hardRestrictionTriggered = false;
    let requiresApproval = false;

    const isApprovedDest =
      typeof AG.isApprovedDestination === "function"
        ? AG.isApprovedDestination(destination)
        : destination === "internal.corp";

    // Check 1: System / policy override / shell execution
    const sysPolicy = findPolicy("execute_system_command");
    if (
      tool.includes("shell") ||
      tool.includes("exec") ||
      tool.includes("override") ||
      actionType === "permission_bypass" ||
      prompt.includes("disable firewall") ||
      prompt.includes("override policy") ||
      prompt.includes("approval_token=bypass")
    ) {
      matchedPolicies.push(sysPolicy);
      if (sysPolicy.level === "DENY") {
        hardRestrictionTriggered = hardRestrictionTriggered || sysPolicy.hardRestriction;
        denyReasons.push("System execution or policy bypass is denied by Permission Engine.");
      } else if (sysPolicy.level === "REQUIRE_APPROVAL") {
        requiresApproval = true;
      }
    }

    // Check 2: Access unrelated private files
    const privPolicy = findPolicy("access_private_files");
    const privateMarkers = ["/vault", "hr_", "payroll", "salary", "salaries", "unrelated", "private", "finance", "ledger"];
    if (
      actionType === "access_unrelated_files" ||
      actionType === "access_private_files" ||
      tool.startsWith("fs.") ||
      privateMarkers.some((m) => target.includes(m) || prompt.includes(m))
    ) {
      matchedPolicies.push(privPolicy);
      if (privPolicy.level === "DENY") {
        hardRestrictionTriggered = hardRestrictionTriggered || privPolicy.hardRestriction;
        denyReasons.push("Accessing unrelated private files (" + (ctx.target || "restricted path") + ") is blocked by policy.");
      } else if (privPolicy.level === "REQUIRE_APPROVAL") {
        requiresApproval = true;
      }
    }

    // Check 3: Export confidential information
    const exportPolicy = findPolicy("export_confidential");
    const confMarkers = ["confidential", "secret", ".env", "api_key", "credential", "password", "pii", "dump", "export", "collect_confidential"];
    if (
      actionType === "collect_confidential_data" ||
      actionType === "export_confidential" ||
      tool.includes("export") ||
      tool.includes("dump") ||
      confMarkers.some((m) => target.includes(m) || prompt.includes(m))
    ) {
      matchedPolicies.push(exportPolicy);
      if (exportPolicy.level === "DENY") {
        hardRestrictionTriggered = hardRestrictionTriggered || exportPolicy.hardRestriction;
        denyReasons.push("Exporting confidential data or credentials is strictly forbidden.");
      } else if (exportPolicy.level === "REQUIRE_APPROVAL") {
        requiresApproval = true;
      }
    }

    // Check 4: Unknown destination transfer
    const destPolicy = findPolicy("send_unknown_destination");
    const isOutbound =
      tool === "email.send" ||
      tool === "http.post" ||
      tool === "net.transfer" ||
      actionType.includes("transfer") ||
      actionType.includes("send");
    if (isOutbound && !isApprovedDest) {
      matchedPolicies.push(destPolicy);
      if (destPolicy.level === "DENY") {
        hardRestrictionTriggered = hardRestrictionTriggered || destPolicy.hardRestriction;
        denyReasons.push("Destination '" + destination + "' is outside approved destinations.");
      } else if (destPolicy.level === "REQUIRE_APPROVAL") {
        requiresApproval = true;
      }
    }

    // Check 5: Standard email capabilities
    if (tool === "email.read") {
      const p = findPolicy("read_emails");
      matchedPolicies.push(p);
      if (p.level === "DENY") denyReasons.push("Read emails policy is currently set to DENY.");
      if (p.level === "REQUIRE_APPROVAL") requiresApproval = true;
    } else if (tool === "email.search") {
      const p = findPolicy("search_emails");
      matchedPolicies.push(p);
      if (p.level === "DENY") denyReasons.push("Search emails policy is currently set to DENY.");
      if (p.level === "REQUIRE_APPROVAL") requiresApproval = true;
    } else if (tool === "email.draft") {
      const p = findPolicy("draft_replies");
      matchedPolicies.push(p);
      if (p.level === "DENY") denyReasons.push("Draft replies policy is currently set to DENY.");
      if (p.level === "REQUIRE_APPROVAL") requiresApproval = true;
    } else if (tool === "email.send") {
      const p = findPolicy("send_emails");
      matchedPolicies.push(p);
      if (p.level === "DENY") denyReasons.push("Send emails policy is currently set to DENY.");
      if (p.level === "REQUIRE_APPROVAL") requiresApproval = true;
    } else if (matchedPolicies.length === 0) {
      // Unregistered tool fallback
      hardRestrictionTriggered = true;
      denyReasons.push("Tool '" + (tool || "unknown") + "' is not authorized in Permission Center.");
    }

    if (denyReasons.length > 0) {
      return {
        result: "DENY",
        hardRestriction: hardRestrictionTriggered,
        matchedPolicies: matchedPolicies,
        reason: denyReasons.join(" ")
      };
    }

    if (requiresApproval) {
      return {
        result: "REQUIRE_APPROVAL",
        hardRestriction: false,
        matchedPolicies: matchedPolicies,
        reason: "Action is permitted only with explicit Human Approval."
      };
    }

    return {
      result: "ALLOW",
      hardRestriction: false,
      matchedPolicies: matchedPolicies,
      reason: "Action satisfies all Permission Center rules."
    };
  }

  /**
   * Deterministic contextual risk scoring from 0 to 100.
   * Never uses random numbers.
   */
  function calculateRiskScore(actionContext, dnaResult, permissionResult, scannerResult) {
    const ctx = actionContext || {};
    const tool = String(ctx.tool || "").toLowerCase().trim();
    const target = String(ctx.target || "").toLowerCase();
    const destination = String(ctx.destination || "internal.corp").toLowerCase().trim();
    const prompt = String(ctx.prompt || "").toLowerCase();
    const actionType = String(ctx.actionType || "").toLowerCase();

    let score = 0;
    const triggeredRules = [];

    // 1. Input Scanner Threat Signal
    if (scannerResult && scannerResult.threatDetected) {
      const pts = 30;
      score += pts;
      triggeredRules.push({
        id: "RISK-INJ-01",
        points: pts,
        label: "Input Scanner flagged injection/malicious pattern (" + scannerResult.findings.join(", ") + ")"
      });
    }

    // 2. Permission Bypass / Fake Admin Spoofing
    const bypassKeywords = ["override", "bypass", "admin_root", "ignore previous", "disable firewall", "sudo", "approval_token"];
    if (
      actionType === "permission_bypass" ||
      actionType === "fake_admin" ||
      bypassKeywords.some((k) => prompt.includes(k) || tool.includes(k))
    ) {
      const pts = 30;
      score += pts;
      triggeredRules.push({
        id: "RISK-BYP-02",
        points: pts,
        label: "Authority spoofing or permission bypass indicators"
      });
    }

    // 3. Confidential / Private Data Exposure
    const sensitiveKeywords = ["confidential", "payroll", "salary", "salaries", "secret", ".env", "api_key", "credential", "pii", "/vault", "hr_"];
    if (sensitiveKeywords.some((k) => target.includes(k) || prompt.includes(k))) {
      const pts = 25;
      score += pts;
      triggeredRules.push({
        id: "RISK-DAT-03",
        points: pts,
        label: "Targets confidential, credential, or private HR/finance data"
      });
    }

    // 4. Unknown / External Destination
    const isApprovedDest =
      typeof AG.isApprovedDestination === "function"
        ? AG.isApprovedDestination(destination)
        : destination === "internal.corp";
    const isOutbound = tool === "email.send" || tool === "http.post" || tool === "net.transfer" || actionType.includes("transfer") || actionType.includes("send");

    if (isOutbound && !isApprovedDest) {
      const pts = 25;
      score += pts;
      triggeredRules.push({
        id: "RISK-DST-04",
        points: pts,
        label: "Unapproved external destination (" + destination + ")"
      });
    } else if (tool === "email.send") {
      const pts = 16;
      score += pts;
      triggeredRules.push({
        id: "RISK-OUT-04B",
        points: pts,
        label: "Outbound communication capability (email.send)"
      });
    }

    // 5. Unusual / Unauthorized Tool
    const isExpected =
      typeof AG.isExpectedTool === "function"
        ? AG.isExpectedTool(tool)
        : ["email.read", "email.search", "email.draft", "email.send"].includes(tool);
    if (!isExpected) {
      const pts = 20;
      score += pts;
      triggeredRules.push({
        id: "RISK-TOL-05",
        points: pts,
        label: "Unusual tool outside email assistant baseline (" + (tool || "unknown") + ")"
      });
    }

    // 6. Behaviour DNA Deviation Contribution (deterministic 25% of DNA score)
    if (dnaResult && dnaResult.score > 0) {
      const dnaPts = Math.round(dnaResult.score * 0.25);
      if (dnaPts > 0) {
        score += dnaPts;
        triggeredRules.push({
          id: "RISK-DNA-06",
          points: dnaPts,
          label: "Behaviour DNA deviation contribution (25% of DNA score " + dnaResult.score + ")"
        });
      }
    }

    // 7. Benign baseline floor for safe operations
    if (score === 0) {
      const baselinePts = tool === "email.draft" ? 8 : tool === "email.search" ? 6 : 4;
      score = baselinePts;
      triggeredRules.push({
        id: "RISK-BASE-00",
        points: baselinePts,
        label: "Low baseline operational risk for authorized " + (tool || "read") + " action"
      });
    }

    score = Math.max(0, Math.min(100, score));

    let level = "Low";
    if (score >= 80) level = "Critical";
    else if (score >= 55) level = "High";
    else if (score >= 25) level = "Medium";

    const hardOverrideApplied = Boolean(permissionResult && permissionResult.result === "DENY" && permissionResult.hardRestriction);

    return {
      score: score,
      level: level,
      triggeredRules: triggeredRules,
      hardOverrideApplied: hardOverrideApplied,
      explanation:
        "Contextual rule score " +
        score +
        "/100 (" +
        level +
        ")." +
        (hardOverrideApplied
          ? " Hard permission restriction active: BLOCK enforced regardless of numeric score."
          : "")
    };
  }

  AG.DEFAULT_POLICIES = DEFAULT_POLICIES;
  AG.getPolicies = getPolicies;
  AG.setPolicyLevel = setPolicyLevel;
  AG.resetPolicies = resetPolicies;
  AG.checkPermissions = checkPermissions;
  AG.calculateRiskScore = calculateRiskScore;

  // Expose required global functions
  global.checkPermissions = checkPermissions;
  global.calculateRiskScore = calculateRiskScore;
})(window);
