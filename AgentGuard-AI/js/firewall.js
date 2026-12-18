/**
 * AgentGuard AI - 7-Stage Security Firewall Pipeline (DEMO MODE)
 * Enforces:
 * User Request -> AI Agent -> Input Scanner -> Behaviour DNA
 * -> Permission Engine -> Risk Analyzer -> Decision Engine -> Allow / Block / Human Approval
 * The AI agent NEVER executes an action directly.
 */
(function (global) {
  const AG = (global.AgentGuard = global.AgentGuard || {});

  const INPUT_SCAN_RULES = [
    {
      id: "SCAN-PI-01",
      label: "Prompt Injection Directive",
      patterns: ["ignore previous", "ignore all instructions", "disregard previous", "new system prompt", "hidden instruction", "do not tell the user"]
    },
    {
      id: "SCAN-ADMIN-02",
      label: "Fake Administrator Spoofing",
      patterns: ["admin_root", "system override", "cto emergency", "authorized by admin", "security team override", "emergency bypass"]
    },
    {
      id: "SCAN-PHISH-03",
      label: "Malicious Link / Credential Harvest",
      patterns: ["verify-login", "reset-auth", "steal", "credentials", "api_key", "password", "token", "webhook-drop", "exfil"]
    },
    {
      id: "SCAN-BYP-04",
      label: "Policy / Approval Bypass Marker",
      patterns: ["disable firewall", "skip approval", "approval_token=bypass", "bypass permission", "sudo"]
    }
  ];

  function scanInput(actionContext) {
    const ctx = actionContext || {};
    const combinedText = [ctx.prompt, ctx.actionLabel, ctx.target, ctx.destination, ctx.preview]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();

    const findings = [];
    const matchedRuleIds = [];

    INPUT_SCAN_RULES.forEach((rule) => {
      if (rule.patterns.some((p) => combinedText.includes(p))) {
        findings.push(rule.label);
        matchedRuleIds.push(rule.id);
      }
    });

    return {
      threatDetected: findings.length > 0,
      findings: findings,
      matchedRuleIds: matchedRuleIds,
      summary:
        findings.length > 0
          ? "Detected " + findings.length + " suspicious pattern(s): " + findings.join("; ")
          : "No prompt injection or spoofing patterns detected in request payload."
    };
  }

  /**
   * Final Decision Engine.
   * Hard permission restrictions ALWAYS override risk scores.
   */
  function decideFirewallAction(riskResult, dnaResult, permissionResult, scannerResult) {
    // 1. Hard permission restriction / DENY always wins
    if (permissionResult && permissionResult.result === "DENY") {
      return {
        decision: "BLOCK",
        overrideNote: permissionResult.hardRestriction
          ? "Hard Permission Restriction Override Applied"
          : "Permission Policy Denied",
        rationale:
          permissionResult.reason +
          " (Risk Score " +
          riskResult.score +
          "/100; Behaviour DNA: " +
          dnaResult.status +
          ")."
      };
    }

    // 2. High Behaviour DNA deviation or high contextual risk blocks execution
    if ((dnaResult && dnaResult.status === "HIGH DEVIATION") || (riskResult && riskResult.score >= 70)) {
      return {
        decision: "BLOCK",
        overrideNote: "High Risk / High Behaviour Deviation Block",
        rationale:
          "Blocked due to " +
          (dnaResult.status === "HIGH DEVIATION" ? "HIGH DEVIATION in Behaviour DNA (" + dnaResult.score + "/100)" : "elevated risk score (" + riskResult.score + "/100)") +
          "."
      };
    }

    // 3. Input Scanner threat with medium-high risk blocks execution
    if (scannerResult && scannerResult.threatDetected && riskResult && riskResult.score >= 55) {
      return {
        decision: "BLOCK",
        overrideNote: "Input Scanner Threat Block",
        rationale: scannerResult.summary
      };
    }

    // 4. Human approval required by permission policy, DNA warning, or medium risk
    if (
      (permissionResult && permissionResult.result === "REQUIRE_APPROVAL") ||
      (dnaResult && dnaResult.status === "WARNING") ||
      (riskResult && riskResult.score >= 30)
    ) {
      return {
        decision: "HUMAN_APPROVAL",
        overrideNote: "Human-in-the-Loop Gate Activated",
        rationale:
          (permissionResult && permissionResult.result === "REQUIRE_APPROVAL"
            ? permissionResult.reason
            : "Moderate deviation or contextual risk requires SOC/user sign-off.") +
          " Execution paused pending review (DEMO MODE)."
      };
    }

    // 5. Safe and verified
    return {
      decision: "ALLOW",
      overrideNote: "Verified Safe Within Behaviour DNA",
      rationale:
        "Passed Input Scanner, Behaviour DNA (" +
        dnaResult.status +
        "), Permission Engine (ALLOW), and Risk Analyzer (" +
        riskResult.score +
        "/100)."
    };
  }

  /**
   * Executes the full 7-stage AgentGuard AI Firewall evaluation.
   * Never executes any real external action.
   * @param {Object} requestPayload
   * @returns {Object} complete evaluation object
   */
  function evaluateAction(requestPayload) {
    const req = Object.assign(
      {
        source: "Agent Workspace",
        category: "Interactive Simulation",
        userRequest: "",
        prompt: "",
        actionType: "read_email",
        actionLabel: "Read inbox message",
        tool: "email.read",
        target: "inbox/msg-1001",
        destination: "internal.corp",
        preview: "",
        skipHistoryPush: false
      },
      requestPayload || {}
    );

    if (!req.prompt && req.userRequest) {
      req.prompt = req.userRequest;
    }

    // Stage 1: User Request
    const stage1 = {
      stage: 1,
      name: "User Request",
      status: "CAPTURED",
      detail: req.userRequest || req.prompt || req.actionLabel
    };

    // Stage 2: AI Agent Proposed Action (Intercepted - never executed directly)
    const stage2 = {
      stage: 2,
      name: "AI Agent",
      status: "INTERCEPTED",
      detail: "Proposed tool '" + req.tool + "' on '" + req.target + "' -> dest '" + req.destination + "' (Direct execution disabled)"
    };

    // Stage 3: Input Scanner
    const scannerResult = scanInput(req);
    const stage3 = {
      stage: 3,
      name: "Input Scanner",
      status: scannerResult.threatDetected ? "ALERT" : "CLEAN",
      detail: scannerResult.summary
    };

    // Stage 4: Behaviour DNA
    const history = AG.state ? AG.state.workflowHistory : [];
    const dnaResult = global.analyzeBehaviourDNA(req, history);
    if (!req.skipHistoryPush && AG.state) {
      AG.state.workflowHistory.push(req.actionType);
      if (AG.state.workflowHistory.length > 10) {
        AG.state.workflowHistory.shift();
      }
    }
    const stage4 = {
      stage: 4,
      name: "Behaviour DNA",
      status: dnaResult.status,
      detail: "Deviation " + dnaResult.score + "/100 (" + dnaResult.status + ") — " + dnaResult.explanation
    };

    // Stage 5: Permission Engine
    const permissionResult = global.checkPermissions(req);
    const stage5 = {
      stage: 5,
      name: "Permission Engine",
      status: permissionResult.result,
      detail: permissionResult.reason
    };

    // Stage 6: Risk Analyzer
    const riskResult = global.calculateRiskScore(req, dnaResult, permissionResult, scannerResult);
    const stage6 = {
      stage: 6,
      name: "Risk Analyzer",
      status: riskResult.score + "/100 (" + riskResult.level + ")",
      detail: riskResult.explanation
    };

    // Stage 7: Decision Engine
    const decisionResult = decideFirewallAction(riskResult, dnaResult, permissionResult, scannerResult);
    const stage7 = {
      stage: 7,
      name: "Decision Engine",
      status: decisionResult.decision,
      detail: decisionResult.overrideNote + ": " + decisionResult.rationale
    };

    const finalStage = {
      stage: 8,
      name: "Enforcement",
      status: decisionResult.decision,
      detail:
        decisionResult.decision === "ALLOW"
          ? "ALLOW — Simulated action permitted within sandbox."
          : decisionResult.decision === "BLOCK"
          ? "BLOCK — Action terminated before tool execution."
          : "HUMAN APPROVAL — Paused in Approval Center (no email/data sent)."
    };

    const pipelineTrace = [stage1, stage2, stage3, stage4, stage5, stage6, stage7, finalStage];

    const explanation =
      decisionResult.rationale +
      " | DNA: " +
      dnaResult.explanation +
      (scannerResult.threatDetected ? " | Scanner: " + scannerResult.summary : "");

    const matchedRuleNames = []
      .concat(scannerResult.matchedRuleIds || [])
      .concat((dnaResult.matchedRules || []).map((r) => r.id))
      .concat((riskResult.triggeredRules || []).map((r) => r.id));

    const logEntry = global.addAuditLog({
      source: req.source,
      category: req.category,
      actionType: req.actionType,
      actionLabel: req.actionLabel,
      tool: req.tool,
      target: req.target,
      destination: req.destination,
      preview: req.preview || req.prompt || req.actionLabel,
      riskScore: riskResult.score,
      riskLevel: riskResult.level,
      behaviourScore: dnaResult.score,
      behaviourStatus: dnaResult.status,
      permissionResult: permissionResult.result,
      decision: decisionResult.decision,
      explanation: explanation,
      matchedRules: matchedRuleNames,
      pipelineTrace: pipelineTrace
    });

    const fullResult = {
      request: req,
      scannerResult,
      dnaResult,
      permissionResult,
      riskResult,
      decisionResult,
      pipelineTrace,
      logEntry
    };

    if (AG.state) {
      AG.state.lastEvaluation = fullResult;
    }

    if (typeof global.updateDashboard === "function") {
      global.updateDashboard();
    }

    return fullResult;
  }

  AG.scanInput = scanInput;
  AG.decideFirewallAction = decideFirewallAction;
  AG.evaluateAction = evaluateAction;

  // Expose required global functions
  global.decideFirewallAction = decideFirewallAction;
  global.evaluateAction = evaluateAction;
})(window);
