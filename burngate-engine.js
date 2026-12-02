// BurnGate engine — browser bundle, spec 0.2.0.
// Plain JS mirror of build/engine/*.ts (same matching behavior,
// verified against the same corpus by build/engine/measure.ts).
// No module system: exposes window.BurnGateEngine.
(function () {
  "use strict";

  // ---- contract (engine-contract-v2.ts, spec 0.2.0) ----
  var ENGINE_VERSION = "0.2.0";
  var RULE_VERSIONS = {
    "OG-COST-01": "1.3.0",
    "OG-AUTH-02": "1.3.0",
    "OG-KEY-03": "1.4.0"
  };
  var HARD_LIMITS = {
    MAX_FILES: 100,
    MAX_FILE_BYTES: 200000,
    MAX_TOTAL_BYTES: 10000000,
    MAX_ZIP_BYTES: 5000000,
    MAX_TIMEOUT_MS: 8000,
    MAX_SNIPPET_LINES: 3,
    MAX_TARGET_CHARS: 2048
  };
  var RULE_LIMIT_NOTES = {
    "OG-COST-01":
      "Static structural check only; option caps passed via a same-file spread object are verified, and SDK calls inside a self-recursive function with no numeric bound are flagged, but dynamic option wrappers, imported option objects, or external gateway timeouts cannot be verified statically. Mutual recursion is not traced.",
    "OG-AUTH-02":
      "Single-file Route Handler analysis; global middleware.ts auth or upstream WAF rate limits are not evaluated. A guard call whose result is discarded (a bare statement) does not count as a guard for value-returning guards.",
    "OG-KEY-03":
      "Detects literal key prefixes (including keys split across concatenated string literals, and keys assembled from same-file string constants) and client-side server-SDK imports, including Vercel AI SDK provider packages (e.g. @ai-sdk/openai); client hooks @ai-sdk/react and ai/react are excluded. A key-shaped token inside a URL value or an obvious placeholder (angle-bracketed, or a body of one repeated character) is not a key. Keys assembled from imported or runtime variables, or fetched at runtime, are out of scope."
  };

  function notRunReport(target, errorCode, error, durationMs) {
    return {
      specVersion: "0.2.0",
      mode: "READ_ONLY_WARN",
      engineVersion: ENGINE_VERSION,
      target: target,
      status: "NOT_RUN",
      errorCode: errorCode,
      error: error,
      scannedFiles: 0,
      skippedFiles: 0,
      truncated: false,
      durationMs: durationMs,
      timedOut: errorCode === "TIMEOUT",
      findings: [],
      openUncertainties: []
    };
  }

  var GITHUB_PUBLIC_URL_PATTERN =
    /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\.git)?\/?$/;

  function clampInt(value, fallback, min, max) {
    if (typeof value !== "number" || !isFinite(value)) return fallback;
    return Math.min(max, Math.max(min, Math.floor(value)));
  }

  function validateScanRequest(input) {
    if (!input || typeof input !== "object") {
      return { ok: false, error: "Request body must be an object", errorCode: "INVALID_REQUEST" };
    }
    if (input.sourceType !== "github_public_url" && input.sourceType !== "zip_buffer") {
      return { ok: false, error: "Unsupported sourceType", errorCode: "INVALID_REQUEST" };
    }
    var trimmed = typeof input.target === "string" ? input.target.trim() : "";
    if (trimmed.length === 0) {
      return { ok: false, error: "Target must be non-empty", errorCode: "INVALID_REQUEST" };
    }
    if (trimmed.length > HARD_LIMITS.MAX_TARGET_CHARS) {
      return { ok: false, error: "Target is too long", errorCode: "INVALID_REQUEST" };
    }
    if (input.sourceType === "github_public_url") {
      if (!GITHUB_PUBLIC_URL_PATTERN.test(trimmed)) {
        return { ok: false, error: "Invalid public GitHub repository URL", errorCode: "INVALID_REQUEST" };
      }
      var segments = trimmed
        .replace(/^https:\/\/github\.com\//, "")
        .replace(/\.git$/, "")
        .replace(/\/$/, "")
        .split("/");
      if (segments.some(function (s) { return s === "." || s === ".."; })) {
        return { ok: false, error: "Invalid public GitHub repository URL", errorCode: "INVALID_REQUEST" };
      }
    }
    var maxFiles = clampInt(input.maxFiles, HARD_LIMITS.MAX_FILES, 1, HARD_LIMITS.MAX_FILES);
    var timeoutMs = clampInt(input.timeoutMs, HARD_LIMITS.MAX_TIMEOUT_MS, 500, HARD_LIMITS.MAX_TIMEOUT_MS);
    return {
      ok: true,
      normalized: {
        sourceType: input.sourceType,
        target: trimmed,
        maxFiles: maxFiles,
        timeoutMs: timeoutMs
      }
    };
  }

  // ---- shared helpers (mirror of rules/util.ts) ----
  function normalizePath(p) {
    return p.replace(/\\/g, "/");
  }
  function byteLength(s) {
    return new TextEncoder().encode(s).length;
  }
  function lineAndColumn(content, index) {
    var line = 1;
    var lineStart = 0;
    var end = Math.min(index, content.length);
    for (var i = 0; i < end; i++) {
      if (content[i] === "\n") {
        line++;
        lineStart = i + 1;
      }
    }
    return { line: line, column: index - lineStart + 1 };
  }
  function snippetLine(content, index) {
    var lc = lineAndColumn(content, index);
    var lines = content.split("\n");
    var raw = (lines[lc.line - 1] || "").trim();
    return raw.length > 200 ? raw.slice(0, 200) : raw;
  }
  // Secret shapes masked in EVERY finding's snippet (round-4 M-03;
  // mirror of maskSnippetSecrets in rules/util.ts). First six mirror
  // KEY_PATTERNS below; sk-ant- and Bearer come from the landing
  // page's existing mask list. Masking form matches redact().
  var SNIPPET_SECRET_PATTERNS = [
    /sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}/g,
    /AIza[A-Za-z0-9_-]{20,}/g,
    /ghp_[A-Za-z0-9]{20,}/g,
    /github_pat_[A-Za-z0-9_]{20,}/g,
    /xai-[A-Za-z0-9]{20,}/g,
    /AKIA[0-9A-Z]{16}/g,
    /sk-ant-[A-Za-z0-9_-]{20,}/g,
    /\bBearer\s+[A-Za-z0-9._~+/=-]{20,}/g
  ];
  function maskSnippetSecrets(text) {
    var out = text;
    SNIPPET_SECRET_PATTERNS.forEach(function (re) {
      re.lastIndex = 0;
      out = out.replace(re, function (tok) {
        return /^Bearer/i.test(tok) ? "Bearer …REDACTED" : tok.slice(0, 7) + "…REDACTED";
      });
    });
    return out;
  }
  function makeFinding(ruleId, filePath, content, index, severity, confidence, why, fix, snippetOverride) {
    var lc = lineAndColumn(content, index);
    return {
      ruleId: ruleId,
      ruleVersion: RULE_VERSIONS[ruleId],
      severity: severity,
      confidence: confidence,
      filePath: filePath,
      line: lc.line,
      column: lc.column,
      evidenceSnippet: maskSnippetSecrets(snippetOverride !== undefined ? snippetOverride : snippetLine(content, index)),
      whyItCostsMoneyOrBreaks: why,
      concreteFix: fix,
      checkLimitNote: RULE_LIMIT_NOTES[ruleId]
    };
  }
  function findMatching(content, openIdx, open, close) {
    var depth = 0;
    var i = openIdx;
    var n = content.length;
    var state = "code";
    while (i < n) {
      var c = content[i];
      var next = i + 1 < n ? content[i + 1] : "";
      if (state === "line") {
        if (c === "\n") state = "code";
        i++;
        continue;
      }
      if (state === "block") {
        if (c === "*" && next === "/") {
          state = "code";
          i += 2;
          continue;
        }
        i++;
        continue;
      }
      if (state === "sq" || state === "dq" || state === "tpl") {
        var quote = state === "sq" ? "'" : state === "dq" ? '"' : "`";
        if (c === "\\") {
          i += 2;
          continue;
        }
        if (c === quote) state = "code";
        i++;
        continue;
      }
      if (c === "/" && next === "/") {
        state = "line";
        i += 2;
        continue;
      }
      if (c === "/" && next === "*") {
        state = "block";
        i += 2;
        continue;
      }
      if (c === "'") state = "sq";
      else if (c === '"') state = "dq";
      else if (c === "`") state = "tpl";
      else if (c === open) depth++;
      else if (c === close) {
        depth--;
        if (depth === 0) return i;
      }
      i++;
    }
    return -1;
  }
  function extractCallArgs(content, openParenIdx) {
    var close = findMatching(content, openParenIdx, "(", ")");
    if (close === -1) return { text: content.slice(openParenIdx + 1), end: content.length };
    return { text: content.slice(openParenIdx + 1, close), end: close };
  }
  function bodySpan(content, from) {
    var i = from;
    while (i < content.length && /\s/.test(content[i])) i++;
    if (content[i] === "{") {
      var close = findMatching(content, i, "{", "}");
      return { start: i, end: close === -1 ? content.length : close };
    }
    var semi = content.indexOf(";", i);
    return { start: i, end: semi === -1 ? content.length : semi };
  }
  function maskNonCode(content) {
    var out = content.split("");
    var n = content.length;
    var state = "code";
    var interpDepths = [];
    var braceDepth = 0;
    function blank(j) {
      if (out[j] !== "\n") out[j] = " ";
    }
    var i = 0;
    while (i < n) {
      var c = content[i];
      var next = i + 1 < n ? content[i + 1] : "";
      if (state === "line") {
        if (c === "\n") state = "code";
        else blank(i);
        i++;
        continue;
      }
      if (state === "block") {
        if (c === "*" && next === "/") {
          state = "code";
          i += 2;
          continue;
        }
        blank(i);
        i++;
        continue;
      }
      if (state === "sq" || state === "dq") {
        var quote = state === "sq" ? "'" : '"';
        if (c === "\\") {
          blank(i);
          if (i + 1 < n) blank(i + 1);
          i += 2;
          continue;
        }
        if (c === quote) {
          state = "code";
          i++;
          continue;
        }
        blank(i);
        i++;
        continue;
      }
      if (state === "tpl") {
        if (c === "\\") {
          blank(i);
          if (i + 1 < n) blank(i + 1);
          i += 2;
          continue;
        }
        if (c === "`") {
          state = "code";
          i++;
          continue;
        }
        if (c === "$" && next === "{") {
          interpDepths.push(braceDepth);
          state = "code";
          i += 2;
          continue;
        }
        blank(i);
        i++;
        continue;
      }
      if (c === "/" && next === "/") {
        state = "line";
        i += 2;
        continue;
      }
      if (c === "/" && next === "*") {
        state = "block";
        i += 2;
        continue;
      }
      if (c === "'") state = "sq";
      else if (c === '"') state = "dq";
      else if (c === "`") state = "tpl";
      else if (c === "{") braceDepth++;
      else if (c === "}") {
        if (interpDepths.length > 0 && braceDepth === interpDepths[interpDepths.length - 1]) {
          interpDepths.pop();
          state = "tpl";
        } else {
          braceDepth--;
        }
      }
      i++;
    }
    return out.join("");
  }
  function findInfiniteLoopSpans(content) {
    var masked = maskNonCode(content);
    var spans = [];
    var m;
    var whileRe = /while\s*\(\s*(?:true|1)\s*\)/g;
    while ((m = whileRe.exec(masked)) !== null) {
      var body = bodySpan(masked, m.index + m[0].length);
      spans.push({ start: m.index, end: body.end });
    }
    var trueIdents = {};
    var declRe = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*true\b/g;
    while ((m = declRe.exec(masked)) !== null) trueIdents[m[1]] = true;
    var identRe = /while\s*\(\s*([A-Za-z_$][\w$]*)\s*\)/g;
    while ((m = identRe.exec(masked)) !== null) {
      if (!trueIdents[m[1]]) continue;
      var ibody = bodySpan(masked, m.index + m[0].length);
      spans.push({ start: m.index, end: ibody.end });
    }
    var doRe = /\bdo\b/g;
    while ((m = doRe.exec(masked)) !== null) {
      var dbody = bodySpan(masked, m.index + m[0].length);
      var tail = masked.slice(dbody.end + 1, dbody.end + 48);
      if (/^\s*while\s*\(\s*(?:true|1)\s*\)/.test(tail)) {
        spans.push({ start: m.index, end: dbody.end });
      }
    }
    var timerRe = /\bsetInterval\s*\(/g;
    while ((m = timerRe.exec(masked)) !== null) {
      var tOpen = m.index + m[0].length - 1;
      var tArgs = extractCallArgs(masked, tOpen);
      spans.push({ start: m.index, end: tArgs.end });
    }
    var forRe = /for\s*\(/g;
    while ((m = forRe.exec(masked)) !== null) {
      var openParen = m.index + m[0].length - 1;
      var closeParen = findMatching(masked, openParen, "(", ")");
      if (closeParen === -1) continue;
      var header = masked.slice(openParen + 1, closeParen);
      var parts = header.split(";");
      if (parts.length >= 3) {
        var cond = (parts[1] || "").trim();
        if (cond === "" || cond === "true" || cond === "1") {
          var fbody = bodySpan(masked, closeParen + 1);
          spans.push({ start: m.index, end: fbody.end });
        }
      }
    }
    return spans;
  }
  function inSpans(spans, index) {
    return spans.some(function (s) { return index >= s.start && index <= s.end; });
  }
  var SDK_CALL_PATTERNS = [
    { kind: "openai-chat", re: /\.chat\s*\.\s*completions\s*\.\s*create\s*(?:\?\.)?\s*\(/g },
    { kind: "openai-responses", re: /\.responses\s*\.\s*create\s*(?:\?\.)?\s*\(/g },
    { kind: "anthropic", re: /\.messages\s*\.\s*create\s*(?:\?\.)?\s*\(/g },
    { kind: "gemini", re: /\.generateContent(?:Stream)?\s*(?:\?\.)?\s*\(/g }
  ];
  var VERCEL_AI_CORE_FNS = ["streamText", "generateText", "streamObject", "generateObject"];
  function vercelAiImportedNames(content) {
    var names = {};
    function collect(list, sep) {
      list.split(",").forEach(function (part) {
        var t = part.trim();
        if (!t) return;
        var mm =
          sep === "as"
            ? /^([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?$/.exec(t)
            : /^([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?$/.exec(t);
        if (mm && VERCEL_AI_CORE_FNS.indexOf(mm[1]) !== -1) names[mm[2] || mm[1]] = true;
      });
    }
    var m;
    var importRe = /import\s*\{([^}]*)\}\s*from\s*['"]ai['"]/g;
    while ((m = importRe.exec(content)) !== null) collect(m[1], "as");
    var requireRe = /(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\(\s*['"]ai['"]\s*\)/g;
    while ((m = requireRe.exec(content)) !== null) collect(m[1], "colon");
    return Object.keys(names);
  }
  function findSdkCalls(content) {
    var masked = maskNonCode(content);
    var calls = [];
    SDK_CALL_PATTERNS.forEach(function (entry) {
      entry.re.lastIndex = 0;
      var m;
      while ((m = entry.re.exec(masked)) !== null) {
        calls.push({ kind: entry.kind, index: m.index, openParen: m.index + m[0].length - 1 });
      }
    });
    vercelAiImportedNames(content).forEach(function (name) {
      var esc = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      var re = new RegExp("\\b" + esc + "\\s*\\(", "g");
      var m;
      while ((m = re.exec(masked)) !== null) {
        calls.push({ kind: "vercel-ai", index: m.index, openParen: m.index + m[0].length - 1 });
      }
    });
    calls.sort(function (a, b) { return a.index - b.index; });
    return calls;
  }
  var CAP_TOKENS = {
    "openai-chat": ["max_completion_tokens", "max_tokens"],
    "openai-responses": ["max_output_tokens"],
    anthropic: ["max_tokens"],
    gemini: ["maxOutputTokens"],
    "vercel-ai": ["maxOutputTokens", "maxTokens"]
  };
  function hasCapToken(argsText, kind) {
    var masked = maskNonCode(argsText);
    return CAP_TOKENS[kind].some(function (tok) {
      return new RegExp("\\b" + tok + "\\s*(?::|[,}])").test(masked);
    });
  }
  function hasCapTokenWithSpread(content, argsText, kind) {
    if (hasCapToken(argsText, kind)) return true;
    var maskedArgs = maskNonCode(argsText);
    var maskedContent = maskNonCode(content);
    var spreadRe = /\.\.\.\s*([A-Za-z_$][\w$]*)/g;
    var m;
    while ((m = spreadRe.exec(maskedArgs)) !== null) {
      var esc = m[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      var decl = new RegExp("(?:const|let|var)\\s+" + esc + "\\s*=\\s*\\{").exec(maskedContent);
      if (!decl) continue;
      var openBrace = decl.index + decl[0].length - 1;
      var close = findMatching(maskedContent, openBrace, "{", "}");
      if (close === -1) continue;
      if (hasCapToken(maskedContent.slice(openBrace + 1, close), kind)) return true;
    }
    return false;
  }
  var SDK_IMPORT_RE =
    /from\s+['"](?:openai|@anthropic-ai\/sdk|@google\/generative-ai)(?:\/[^'"]*)?['"]|from\s+['"]ai['"]|from\s+['"]@ai-sdk\/(?!react(?:['"]|\/))[^'"]+['"]|require\(\s*['"](?:openai|@anthropic-ai\/sdk|@google\/generative-ai)(?:\/[^'"]*)?['"]\s*\)|require\(\s*['"]ai['"]\s*\)|require\(\s*['"]@ai-sdk\/(?!react(?:['"]|\/))[^'"]+['"]\s*\)/;
  function usesPaidSdk(content) {
    return (
      findSdkCalls(content).length > 0 ||
      SDK_IMPORT_RE.test(content) ||
      /\bnew\s+(?:OpenAI|Anthropic|GoogleGenerativeAI|GoogleGenAI)\s*\(/.test(content) ||
      /\b(?:createOpenAI|createAnthropic|createGoogleGenerativeAI)\s*\(/.test(content) ||
      /\b(?:openai|anthropic)\s*\(\s*['"]/.test(content)
    );
  }

  // ---- OG-COST-01 (mirror of rules/cost.ts) ----
  var KIND_LABEL = {
    "openai-chat": "OpenAI chat.completions.create",
    "openai-responses": "OpenAI responses.create",
    anthropic: "Anthropic messages.create",
    gemini: "Gemini generateContent",
    "vercel-ai": "Vercel AI SDK call (streamText/generateText/streamObject/generateObject)"
  };
  // ROUND-4 EXPERIMENT B (limit 1, cost-bad-17): self-recursive
  // functions whose repetition is governed only by runtime data.
  // Deterministic approximation: a named function that (a) contains
  // an SDK call, (b) calls itself inside its own body, and (c) has NO
  // numeric bound anywhere in the body — no comparison of an
  // identifier against a numeric literal or against an identifier
  // declared as a numeric const in this file. Any numeric bound
  // suppresses the flag (bounded recursion is legitimate). Mutual
  // recursion (A->B->A) is NOT traced and stays a limitation.
  function findUnboundedRecursiveCalls(content) {
    var masked = maskNonCode(content);
    var flagged = {};
    var calls = findSdkCalls(content);
    if (calls.length === 0) return flagged;
    var numericConsts = {};
    var m;
    var numDeclRe = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\d/g;
    while ((m = numDeclRe.exec(masked)) !== null) numericConsts[m[1]] = true;
    function hasNumericBound(bodyText) {
      if (/\b[A-Za-z_$][\w$.]*\s*(?:>=|<=|>|<|===|!==|==|!=)\s*\d/.test(bodyText)) return true;
      if (/\d\s*(?:>=|<=|>|<|===|!==|==|!=)\s*[A-Za-z_$]/.test(bodyText)) return true;
      var names = Object.keys(numericConsts);
      for (var i = 0; i < names.length; i++) {
        var esc = names[i].replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        if (new RegExp("\\b[A-Za-z_$][\\w$.]*\\s*(?:>=|<=|>|<|===|!==|==|!=)\\s*" + esc + "\\b").test(bodyText)) return true;
        if (new RegExp("\\b" + esc + "\\s*(?:>=|<=|>|<|===|!==|==|!=)\\s*[A-Za-z_$]").test(bodyText)) return true;
      }
      return false;
    }
    // Body start for declarations: a TS return-type annotation may sit
    // between the parameter list / arrow and the body, so locate the
    // first '{' that precedes any ';' (a ';' first means an overload
    // signature or abstract declaration — no body to scan).
    function declBody(from) {
      var brace = masked.indexOf("{", from);
      var semi = masked.indexOf(";", from);
      if (brace === -1 || (semi !== -1 && semi < brace)) return null;
      return bodySpan(masked, brace);
    }
    var bodies = [];
    var fnRe = /(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(/g;
    while ((m = fnRe.exec(masked)) !== null) {
      var openParen = m.index + m[0].length - 1;
      var closeParen = findMatching(masked, openParen, "(", ")");
      if (closeParen === -1) continue;
      var b = declBody(closeParen + 1);
      if (b) bodies.push({ name: m[1], start: b.start, end: b.end });
    }
    var arrowRe = /(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)(?:\s*:[^\n=]*?)?\s*=>/g;
    while ((m = arrowRe.exec(masked)) !== null) {
      var ab = bodySpan(masked, m.index + m[0].length);
      bodies.push({ name: m[1], start: ab.start, end: ab.end });
    }
    for (var fi = 0; fi < bodies.length; fi++) {
      var fn = bodies[fi];
      var bodyText = masked.slice(fn.start, fn.end + 1);
      var fesc = fn.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      if (!new RegExp("\\b" + fesc + "\\s*\\(").test(bodyText)) continue; // no self-call
      if (hasNumericBound(bodyText)) continue; // bounded recursion
      for (var ci = 0; ci < calls.length; ci++) {
        var c = calls[ci];
        if (c.index >= fn.start && c.index <= fn.end) flagged[c.index] = true;
      }
    }
    return flagged;
  }
  function scanCost(filePath, content) {
    var findings = [];
    var loops = findInfiniteLoopSpans(content);
    var recursive = findUnboundedRecursiveCalls(content);
    findSdkCalls(content).forEach(function (call) {
      var args = extractCallArgs(content, call.openParen);
      var capped = hasCapTokenWithSpread(content, args.text, call.kind);
      var inLoop = inSpans(loops, call.index);
      var label = KIND_LABEL[call.kind];
      if (inLoop) {
        findings.push(
          makeFinding(
            "OG-COST-01",
            filePath,
            content,
            call.index,
            "HIGH",
            "HIGH",
            label +
              " is called inside an unbounded loop or repeating timer (while(true) / for(;;) / setInterval). Even with an output cap, every iteration is a new paid request, so a stuck or adversarial loop can spend without limit.",
            "Bound the loop (max iterations / total token budget / deadline) and add a circuit breaker, in addition to setting an output-token cap on the call."
          )
        );
        return;
      }
      if (recursive[call.index]) {
        findings.push(
          makeFinding(
            "OG-COST-01",
            filePath,
            content,
            call.index,
            "HIGH",
            "MEDIUM",
            label +
              " is called inside a self-recursive function with no numeric bound in the code. How many paid calls happen is decided by runtime data (e.g. model output), so spend can repeat without a code-level limit.",
            "Add an explicit recursion budget (max rounds / depth counter checked against a numeric limit) and a total token budget, in addition to the per-call output cap."
          )
        );
        return;
      }
      if (!capped) {
        if (call.kind === "anthropic") return;
        findings.push(
          makeFinding(
            "OG-COST-01",
            filePath,
            content,
            call.index,
            "HIGH",
            "HIGH",
            label +
              " is called without an output-token cap (" +
              CAP_TOKENS[call.kind].join(" or ") +
              "). A single request can generate up to the model maximum, so one call — or one abusive user — can cost far more than intended.",
            "Pass an explicit output cap sized to the feature, e.g. " +
              CAP_TOKENS[call.kind][0] +
              ": 512, and enforce a per-user budget on top of it."
          )
        );
      }
    });
    return findings;
  }

  // ---- OG-AUTH-02 (mirror of rules/auth.ts) ----
  var METHODS = "GET|POST|PUT|PATCH|DELETE";
  function isRouteFile(filePath) {
    var p = filePath.replace(/\\/g, "/");
    return (
      /(^|\/)app\/(?:.*\/)?route\.(?:ts|tsx|js|jsx|mts|mjs)$/.test(p) ||
      /(^|\/)pages\/api\/.+\.(?:ts|tsx|js|jsx|mts|mjs)$/.test(p)
    );
  }
  var GUARD_TOKEN_RE =
    /\b(?:getServerSession|getSession|verifyToken|currentUser|requireAuth|withAuth|getToken|validateSession|checkAuth|isAuthenticated)\b|\bauth\s*\(|\bclerk\b/i;
  var GUARD_WRAPPERS = {};
  ["withAuth", "requireAuth", "withAuthentication", "withSession", "protectedHandler", "authMiddleware", "withClerkAuth", "authenticated"].forEach(
    function (w) { GUARD_WRAPPERS[w] = true; }
  );
  var GUARD_NAME_RE = /auth|login|session|guard|clerk/i;
  function resolveIdentifierBody(content, name) {
    var esc = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    var fn = new RegExp("(?:export\\s+)?(?:async\\s+)?function\\s+" + esc + "\\s*\\(").exec(content);
    if (fn) {
      var openParen = fn.index + fn[0].length - 1;
      var closeParen = findMatching(content, openParen, "(", ")");
      if (closeParen !== -1) return bodySpan(content, closeParen + 1);
    }
    var cn = new RegExp(
      "(?:export\\s+)?const\\s+" + esc + "\\s*=\\s*(?:async\\s+)?(?:\\([^)]*\\)|[A-Za-z_$][\\w$]*)\\s*=>"
    ).exec(content);
    if (cn) return bodySpan(content, cn.index + cn[0].length);
    return null;
  }
  function extractHandlers(content) {
    var handlers = [];
    var m;
    var fnRe = new RegExp("export\\s+(?:async\\s+)?function\\s+(" + METHODS + ")\\s*\\(", "g");
    while ((m = fnRe.exec(content)) !== null) {
      var openParen = m.index + m[0].length - 1;
      var closeParen = findMatching(content, openParen, "(", ")");
      if (closeParen === -1) continue;
      handlers.push({ method: m[1], declIndex: m.index, body: bodySpan(content, closeParen + 1), guardedByWrapper: false });
    }
    var constRe = new RegExp("export\\s+const\\s+(" + METHODS + ")\\s*=\\s*", "g");
    while ((m = constRe.exec(content)) !== null) {
      var restStart = m.index + m[0].length;
      var rest = content.slice(restStart);
      var arrow = /^(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>/.exec(rest);
      if (arrow) {
        handlers.push({ method: m[1], declIndex: m.index, body: bodySpan(content, restStart + arrow[0].length), guardedByWrapper: false });
        continue;
      }
      var wrapper = /^([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(/.exec(rest);
      if (wrapper) {
        var name = wrapper[1].split(".").pop() || wrapper[1];
        var wOpen = restStart + wrapper[0].length - 1;
        var wArgs = extractCallArgs(content, wOpen);
        var ref = /^([A-Za-z_$][\w$]*)$/.exec(wArgs.text.trim());
        handlers.push({
          method: m[1],
          declIndex: m.index,
          body: { start: wOpen, end: wArgs.end },
          guardedByWrapper: !!GUARD_WRAPPERS[name] || GUARD_NAME_RE.test(name),
          refName: ref ? ref[1] : undefined
        });
        continue;
      }
      var bare = /^([A-Za-z_$][\w$]*)\s*;?$/.exec(rest.trim().split("\n")[0]);
      if (bare) {
        handlers.push({
          method: m[1],
          declIndex: m.index,
          body: { start: 0, end: content.length },
          guardedByWrapper: false,
          refName: bare[1]
        });
      }
    }
    var defFn = /export\s+default\s+(?:async\s+)?function\s*\w*\s*\(/.exec(content);
    if (defFn) {
      var dOpen = defFn.index + defFn[0].length - 1;
      var dClose = findMatching(content, dOpen, "(", ")");
      if (dClose !== -1) {
        handlers.push({ method: "default", declIndex: defFn.index, body: bodySpan(content, dClose + 1), guardedByWrapper: false });
      }
    } else {
      var defArrow = /export\s+default\s+(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>/.exec(content);
      if (defArrow) {
        handlers.push({
          method: "default",
          declIndex: defArrow.index,
          body: bodySpan(content, defArrow.index + defArrow[0].length),
          guardedByWrapper: false
        });
      }
    }
    return handlers;
  }
  // ROUND-4 EXPERIMENT A (limit 2, auth-bad-13): a guard call whose
  // result is discarded does not enforce anything for value-returning
  // guards (auth(), getServerSession(), ...). A guard occurrence counts
  // only when it is NOT a bare expression statement: it must be
  // assigned, returned, used in a condition, passed as an argument, or
  // otherwise consumed. Deliberately narrow: applies only when the
  // statement containing the call consists of nothing but an optional
  // `await` before the call and a `;` right after its closing paren.
  // Guards whose names conventionally mean "enforce or throw/redirect"
  // (requireAuth, validateSession, checkAuth, withAuth) are exempt from
  // the discarded-result check: for them a bare call IS the enforcement.
  // The check applies only to value-returning getters whose result the
  // caller must inspect: auth, getServerSession, getSession,
  // currentUser, getToken, isAuthenticated.
  var DISCARDED_CHECK_NAMES = {};
  ["auth", "getServerSession", "getSession", "currentUser", "getToken", "isAuthenticated"].forEach(
    function (n) { DISCARDED_CHECK_NAMES[n] = true; }
  );
  function guardCallEnforced(text, matchIndex, matchText) {
    var nameMatch = /^[A-Za-z_$][\w$]*/.exec(matchText);
    if (nameMatch && !DISCARDED_CHECK_NAMES[nameMatch[0]]) return true;
    // Statement start: just after the previous ; { } boundary.
    var s = matchIndex - 1;
    while (s >= 0 && text[s] !== ";" && text[s] !== "{" && text[s] !== "}") s--;
    var prefix = text.slice(s + 1, matchIndex).trim();
    if (prefix !== "" && prefix !== "await") return true; // result is consumed somehow
    // Bare statement so far. If this occurrence is not a call (e.g. the
    // `clerk` identifier), conservatively treat it as a guard clue.
    var openRel = text.slice(matchIndex).indexOf("(");
    if (openRel === -1) return true;
    var openIdx = matchIndex + openRel;
    // The token between match start and '(' must be just the guard name.
    if (!/^[A-Za-z_$][\w$]*\s*$/.test(text.slice(matchIndex, openIdx))) return true;
    var close = findMatching(text, openIdx, "(", ")");
    if (close === -1) return true;
    var j = close + 1;
    while (j < text.length && /\s/.test(text[j])) j++;
    // Discarded iff the call is immediately terminated by ';' or by the
    // end of the enclosing text.
    return !(j >= text.length || text[j] === ";");
  }
  function firstEnforcedGuardIndex(text) {
    var re = new RegExp(GUARD_TOKEN_RE.source, "gi");
    var m;
    while ((m = re.exec(text)) !== null) {
      if (guardCallEnforced(text, m.index, m[0])) return m.index;
    }
    return -1;
  }
  function isGuarded(content, masked, body, bodyText, callsInBody) {
    var guardIdx = firstEnforcedGuardIndex(bodyText);
    if (
      guardIdx !== -1 &&
      (callsInBody.length === 0 || body.start + guardIdx < callsInBody[0].index)
    ) {
      return true;
    }
    var callRe = /([A-Za-z_$][\w$]*)\s*\(/g;
    var seen = {};
    var m;
    while ((m = callRe.exec(bodyText)) !== null) {
      var name = m[1];
      if (seen[name]) continue;
      seen[name] = true;
      var helper = resolveIdentifierBody(content, name);
      if (!helper) continue;
      var helperText = masked.slice(helper.start, helper.end + 1);
      if (firstEnforcedGuardIndex(helperText) !== -1) return true;
    }
    return false;
  }
  function scanAuth(filePath, content) {
    if (!isRouteFile(filePath)) return [];
    if (!usesPaidSdk(content)) return [];
    var findings = [];
    var calls = findSdkCalls(content);
    var masked = maskNonCode(content);
    extractHandlers(content).forEach(function (h) {
      if (h.guardedByWrapper) return;
      var body = h.body;
      if (h.refName) {
        var resolved = resolveIdentifierBody(content, h.refName);
        if (resolved) body = resolved;
      }
      var bodyText = masked.slice(body.start, body.end + 1);
      var callsInBody = calls
        .filter(function (c) { return c.index >= body.start && c.index <= body.end; })
        .sort(function (a, b) { return a.index - b.index; });
      if (isGuarded(content, masked, body, bodyText, callsInBody)) return;
      var callInBody = callsInBody.length > 0;
      var wholeFileFallback = body.start === 0 && body.end === content.length;
      if (!callInBody && !wholeFileFallback) return;
      if (wholeFileFallback && calls.length === 0) return;
      findings.push(
        makeFinding(
          "OG-AUTH-02",
          filePath,
          content,
          h.declIndex,
          "HIGH",
          "HIGH",
          "Route handler " +
            h.method +
            " calls a paid AI SDK with no authentication guard in the handler. Anyone who finds this URL can run up the site's AI bill anonymously.",
          "Check the session before the SDK call (e.g. const session = await auth(); if (!session) return a 401 Response), or wrap the handler with an auth wrapper such as withAuth."
        )
      );
    });
    return findings;
  }

  // ---- OG-KEY-03 (mirror of rules/key.ts) ----
  function isExcludedPath(filePath) {
    var p = filePath.replace(/\\/g, "/");
    var base = p.split("/").pop() || p;
    if (base === ".env.example" || p.endsWith(".env.example")) return true;
    if (p.indexOf("__tests__") !== -1) return true;
    if (/\.(?:test|spec)\.[tj]sx?$/.test(base)) return true;
    var tokens = p.split(/[^A-Za-z0-9]+/).map(function (t) { return t.toLowerCase(); });
    return tokens.some(function (t) {
      return ["test", "tests", "spec", "sample", "samples", "fixture", "fixtures", "mock", "mocks"].indexOf(t) !== -1;
    });
  }
  function isClientFile(content) {
    var head = content.slice(0, 400);
    if (/(^|\n)\s*['"]use client['"]\s*;?/.test(head)) return true;
    var i = 0;
    var n = content.length;
    while (i < n) {
      var c = content[i];
      var next = i + 1 < n ? content[i + 1] : "";
      if (/\s/.test(c)) {
        i++;
        continue;
      }
      if (c === "/" && next === "/") {
        var nl = content.indexOf("\n", i);
        i = nl === -1 ? n : nl + 1;
        continue;
      }
      if (c === "/" && next === "*") {
        var end = content.indexOf("*/", i + 2);
        if (end === -1) return false;
        i = end + 2;
        continue;
      }
      break;
    }
    return /^['"]use client['"]\s*;?/.test(content.slice(i));
  }
  function joinConcatenatedLiterals(content) {
    return content.replace(/(["'])[ \t]*\+[ \t]*(["'])/g, "");
  }
  function isNextPublicAssignment(src, tokenIndex, lineText) {
    if (/\bNEXT_PUBLIC_[A-Z0-9_]*\s*[:=]/.test(lineText)) return true;
    var before = src.slice(Math.max(0, tokenIndex - 400), tokenIndex);
    var re = /\bNEXT_PUBLIC_[A-Z0-9_]*\s*[:=]/g;
    var lastEnd = -1;
    var mm;
    while ((mm = re.exec(before)) !== null) lastEnd = mm.index + mm[0].length;
    if (lastEnd === -1) return false;
    return before.slice(lastEnd).indexOf(";") === -1;
  }
  var KEY_PATTERNS = [
    { name: "OpenAI-style key (sk-)", re: /sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}/g },
    { name: "Google API key (AIza)", re: /AIza[A-Za-z0-9_-]{20,}/g },
    { name: "GitHub personal token (ghp_)", re: /ghp_[A-Za-z0-9]{20,}/g },
    { name: "GitHub fine-grained token", re: /github_pat_[A-Za-z0-9_]{20,}/g },
    { name: "xAI key (xai-)", re: /xai-[A-Za-z0-9]{20,}/g },
    { name: "AWS access key id (AKIA)", re: /AKIA[0-9A-Z]{16}/g }
  ];
  var PLACEHOLDER_RE = /your|example|placeholder|xxxx|dummy|fake|redacted|changeme|insert|sample/i;
  // A-8 (evolution round 6): value-shape judgment for OG-KEY-03.
  // A key-shaped token is not a key when the string literal holding
  // it is a URL (a docs link whose query carries a key-shaped value)
  // or an obvious placeholder (angle-bracketed, or a body of one
  // repeated character such as all zeros). Only the enclosing literal
  // is judged, so a real key elsewhere on the same line is unaffected.
  // A token outside any string literal is never excluded by this.
  // Fresh regex per call, and a non-global token regex: both helpers
  // run inside the KEY_PATTERNS scan loop, so they must never touch
  // those shared /g regexes — resetting their lastIndex mid-iteration
  // would rewind the outer scan into a loop.
  function enclosingLiteral(src, index) {
    var re = /"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`/g;
    var m;
    while ((m = re.exec(src)) !== null) {
      if (index >= m.index && index < m.index + m[0].length) {
        return m[0].slice(1, -1);
      }
      if (m.index > index) break;
    }
    return null;
  }
  var ANY_KEY_TOKEN_RE =
    /sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}|AIza[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xai-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}/;
  function isUrlValue(value) {
    var v = value.trim();
    return /^https?:\/\//i.test(v) || v.indexOf("://") !== -1;
  }
  function keyBodyIsRepeatedChar(token) {
    var body = token.replace(
      /^(?:sk-(?:proj-|svcacct-)?|AIza|ghp_|github_pat_|xai-|AKIA)/,
      ""
    );
    return body !== token && body.length >= 8 && /^([A-Za-z0-9_-])\1+$/.test(body);
  }
  function isNonKeyValue(value) {
    var v = value.trim();
    if (isUrlValue(v)) return true;
    if (/^<[^>]*>$/.test(v)) return true;
    var m = ANY_KEY_TOKEN_RE.exec(v);
    return m !== null && keyBodyIsRepeatedChar(m[0]);
  }
  function redact(token) {
    return token.slice(0, 7) + "…REDACTED";
  }
  // ROUND-4 EXPERIMENT C (limit 4, key-bad-16): constant folding of
  // same-file string constants. Collect `const NAME = "literal"`
  // declarations (single-line literals, name never reassigned), then
  // evaluate `+` chains whose operands are literals or those names.
  // A chain counts only if at least one operand is an identifier —
  // pure literal chains are already handled by
  // joinConcatenatedLiterals. Anything unresolved (imports, function
  // calls, reassigned names, template interpolation) aborts the chain:
  // this is literal folding, not dataflow analysis.
  function splitChainOperands(span) {
    var parts = [];
    var cur = "";
    var quote = null;
    for (var i = 0; i < span.length; i++) {
      var c = span[i];
      if (quote) {
        cur += c;
        if (c === "\\") {
          if (i + 1 < span.length) cur += span[++i];
        } else if (c === quote) quote = null;
        continue;
      }
      if (c === '"' || c === "'") {
        quote = c;
        cur += c;
        continue;
      }
      if (c === "+") {
        parts.push(cur.trim());
        cur = "";
        continue;
      }
      cur += c;
    }
    if (quote) return null;
    parts.push(cur.trim());
    return parts;
  }
  function findFoldedChains(content) {
    var consts = {};
    var declRe = /(?:^|\n)[ \t]*(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*=\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')[ \t]*;?/g;
    var m;
    while ((m = declRe.exec(content)) !== null) {
      if (!consts.hasOwnProperty(m[1])) consts[m[1]] = m[2].slice(1, -1);
    }
    var names = Object.keys(consts);
    if (names.length === 0) return [];
    // A name that is assigned anywhere else is not a constant here.
    for (var ni = 0; ni < names.length; ni++) {
      var esc = names[ni].replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      var assigns = content.match(new RegExp("\\b" + esc + "\\s*=[^=]", "g")) || [];
      if (assigns.length !== 1) delete consts[names[ni]];
    }
    if (Object.keys(consts).length === 0) return [];
    var out = [];
    var operand = "(?:[A-Za-z_$][\\w$]*|\"(?:\\\\.|[^\"\\\\])*\"|'(?:\\\\.|[^'\\\\])*')";
    var chainRe = new RegExp(operand + "(?:\\s*\\+\\s*" + operand + ")+", "g");
    while ((m = chainRe.exec(content)) !== null) {
      var parts = splitChainOperands(m[0]);
      if (!parts || parts.length < 2) continue;
      var value = "";
      var hasIdent = false;
      var ok = true;
      for (var pi = 0; pi < parts.length; pi++) {
        var p = parts[pi];
        if (/^["']/.test(p)) {
          value += p.slice(1, -1);
        } else if (/^[A-Za-z_$][\w$]*$/.test(p) && consts.hasOwnProperty(p)) {
          hasIdent = true;
          value += consts[p];
        } else {
          ok = false;
          break;
        }
      }
      if (ok && hasIdent) out.push({ index: m.index, value: value });
    }
    return out;
  }
  function scanKey(filePath, content) {
    if (isExcludedPath(filePath)) return [];
    var findings = [];
    var client = isClientFile(content);
    var lines = content.split("\n");
    if (client) {
      var importMatch = SDK_IMPORT_RE.exec(content);
      if (importMatch) {
        findings.push(
          makeFinding(
            "OG-KEY-03",
            filePath,
            content,
            importMatch.index,
            "HIGH",
            "HIGH",
            "This 'use client' file imports a server AI SDK. The SDK (and any key it is configured with) is bundled for the browser, exposing the key to every visitor.",
            "Move the SDK call into a Route Handler or Server Action and call it from the client over HTTP; keep the key in a server-only environment variable."
          )
        );
      }
    }
    var seen = {};
    var sources = [content, joinConcatenatedLiterals(content)];
    sources.forEach(function (src) {
      var srcLines = src.split("\n");
      KEY_PATTERNS.forEach(function (entry) {
        entry.re.lastIndex = 0;
        var m;
        while ((m = entry.re.exec(src)) !== null) {
          var token = m[0];
          if (PLACEHOLDER_RE.test(token)) continue;
          var lc = lineAndColumn(src, m.index);
          var lineText = srcLines[lc.line - 1] || "";
          if (PLACEHOLDER_RE.test(lineText) && /=\s*['"]?(?:your|example|placeholder)/i.test(lineText)) continue;
          // A-8: the token's own literal is a URL or an obvious
          // placeholder, not a key.
          var literal = enclosingLiteral(src, m.index);
          if (literal !== null && isNonKeyValue(literal)) continue;
          var nextPublic = isNextPublicAssignment(src, m.index, lineText);
          if (!client && !nextPublic) continue;
          var dedupeKey = lc.line + ":" + token.slice(0, 12);
          if (seen[dedupeKey]) continue;
          seen[dedupeKey] = true;
          var redactedLine = lineText.trim().replace(token, redact(token));
          findings.push(
            makeFinding(
              "OG-KEY-03",
              filePath,
              src,
              m.index,
            "HIGH",
            "HIGH",
            client
              ? "A hardcoded " + entry.name + " sits in a 'use client' file, so it is shipped to every visitor's browser and can be copied and spent by anyone."
              : "A hardcoded " + entry.name + " is assigned to a NEXT_PUBLIC_ variable. NEXT_PUBLIC_ values are inlined into the client bundle, so the key becomes public.",
            "Remove the literal, rotate the exposed key, and read it server-side from an environment variable that is not prefixed with NEXT_PUBLIC_.",
            redactedLine.length > 200 ? redactedLine.slice(0, 200) : redactedLine
          )
        );
        }
      });
    });
    // ROUND-4 EXPERIMENT C: keys assembled from same-file string
    // constants (PART_A + PART_B). Same gating as literals: the file
    // must be a client file, or the chain must sit in a NEXT_PUBLIC_
    // assignment.
    findFoldedChains(content).forEach(function (chain) {
      if (PLACEHOLDER_RE.test(chain.value)) return;
      // A-8: a folded value that is a URL or an obvious placeholder
      // is not a key either.
      if (isNonKeyValue(chain.value)) return;
      for (var ki = 0; ki < KEY_PATTERNS.length; ki++) {
        var entry = KEY_PATTERNS[ki];
        entry.re.lastIndex = 0;
        var km = entry.re.exec(chain.value);
        if (!km) continue;
        var lc = lineAndColumn(content, chain.index);
        var lineText = lines[lc.line - 1] || "";
        var nextPublic = isNextPublicAssignment(content, chain.index, lineText);
        if (!client && !nextPublic) continue;
        var dedupeKey = "fold:" + lc.line + ":" + km[0].slice(0, 12);
        if (seen[dedupeKey]) continue;
        seen[dedupeKey] = true;
        var snippet = lineText.trim();
        findings.push(
          makeFinding(
            "OG-KEY-03",
            filePath,
            content,
            chain.index,
            "HIGH",
            "MEDIUM",
            client
              ? "A " + entry.name + " is assembled from string constants in this 'use client' file (" + redact(km[0]) + " after joining), so the full key is shipped to every visitor's browser and can be copied and spent by anyone."
              : "A " + entry.name + " is assembled from string constants and assigned to a NEXT_PUBLIC_ variable. NEXT_PUBLIC_ values are inlined into the client bundle, so the key becomes public.",
            "Remove the assembled literal, rotate the exposed key, and read it server-side from an environment variable that is not prefixed with NEXT_PUBLIC_.",
            snippet.length > 200 ? snippet.slice(0, 200) : snippet
          )
        );
        break;
      }
    });
    return findings;
  }

  // ---- entry point (mirror of engine/index.ts) ----
  function isMiddlewarePath(p) {
    var base = normalizePath(p).split("/").pop() || "";
    return /^middleware\.(?:ts|tsx|js|jsx|mts|mjs)$/.test(base);
  }

  function scanRepository(files, options) {
    var start =
      options && typeof options.startedAt === "number" && isFinite(options.startedAt)
        ? options.startedAt
        : Date.now();
    var target = options && typeof options.target === "string" ? options.target : "";

    if (!Array.isArray(files)) {
      return notRunReport(target, "INVALID_REQUEST", "files must be an array of { path, content }", Math.max(0, Date.now() - start));
    }
    if (target.trim().length === 0) {
      return notRunReport(target, "INVALID_REQUEST", "target must be non-empty", Math.max(0, Date.now() - start));
    }

    var hasMiddleware = files.some(function (f) {
      return f && typeof f.path === "string" && isMiddlewarePath(f.path);
    });

    var findings = [];
    var openUncertainties = [];
    var scannedFiles = 0;
    var skippedFiles = 0;
    var truncated = false;
    var timedOut = false;
    var totalBytes = 0;
    var capNoteAdded = false;

    for (var i = 0; i < files.length; i++) {
      if (Date.now() - start > HARD_LIMITS.MAX_TIMEOUT_MS) {
        timedOut = true;
        truncated = true;
        skippedFiles += files.length - i;
        openUncertainties.push(
          "Scan exceeded the " + HARD_LIMITS.MAX_TIMEOUT_MS + "ms timeout; remaining files were not scanned."
        );
        break;
      }
      if (scannedFiles + skippedFiles >= HARD_LIMITS.MAX_FILES) {
        truncated = true;
        skippedFiles += files.length - i;
        if (!capNoteAdded) {
          capNoteAdded = true;
          openUncertainties.push(
            "File cap reached: only the first " + HARD_LIMITS.MAX_FILES + " files were considered; the rest were not scanned."
          );
        }
        break;
      }
      var file = files[i];
      if (!file || typeof file.path !== "string" || typeof file.content !== "string") {
        skippedFiles++;
        continue;
      }
      var size = byteLength(file.content);
      if (size > HARD_LIMITS.MAX_FILE_BYTES) {
        skippedFiles++;
        continue;
      }
      if (totalBytes + size > HARD_LIMITS.MAX_TOTAL_BYTES) {
        truncated = true;
        skippedFiles++;
        if (!capNoteAdded) {
          capNoteAdded = true;
          openUncertainties.push(
            "Total size cap reached (" + HARD_LIMITS.MAX_TOTAL_BYTES + " bytes); some files were not scanned."
          );
        }
        continue;
      }
      totalBytes += size;
      scannedFiles++;
      var path = normalizePath(file.path);
      findings = findings.concat(scanCost(path, file.content));
      findings = findings.concat(scanAuth(path, file.content));
      findings = findings.concat(scanKey(path, file.content));
    }

    if (hasMiddleware) {
      var downgraded = false;
      findings.forEach(function (f) {
        if (f.ruleId === "OG-AUTH-02" && f.confidence !== "MEDIUM") {
          f.confidence = "MEDIUM";
          downgraded = true;
        }
      });
      if (downgraded) {
        openUncertainties.push(
          "A middleware.ts file is present in this repository. It may authenticate routes globally, so OG-AUTH-02 findings are reported at MEDIUM confidence: single-file analysis cannot verify what middleware.ts actually enforces."
        );
      }
    }

    findings.sort(function (a, b) {
      if (a.filePath === b.filePath) {
        return a.line - b.line || (a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0);
      }
      return a.filePath < b.filePath ? -1 : 1;
    });

    var durationMs = Math.max(0, Date.now() - start);
    var report = {
      specVersion: "0.2.0",
      mode: "READ_ONLY_WARN",
      engineVersion: ENGINE_VERSION,
      target: target,
      status: truncated || timedOut ? "PARTIAL" : "COMPLETED",
      scannedFiles: scannedFiles,
      skippedFiles: skippedFiles,
      truncated: truncated,
      durationMs: durationMs,
      timedOut: timedOut,
      findings: findings,
      openUncertainties: openUncertainties
    };
    if (options && typeof options.commitSha === "string" && options.commitSha.length > 0) {
      report.commitSha = options.commitSha;
    }
    return report;
  }

  window.BurnGateEngine = {
    scanRepository: scanRepository,
    HARD_LIMITS: HARD_LIMITS,
    RULE_VERSIONS: RULE_VERSIONS,
    ENGINE_VERSION: ENGINE_VERSION,
    RULE_LIMIT_NOTES: RULE_LIMIT_NOTES,
    notRunReport: notRunReport,
    validateScanRequest: validateScanRequest
  };
})();
