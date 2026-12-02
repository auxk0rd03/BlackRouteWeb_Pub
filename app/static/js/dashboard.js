(function () {
  "use strict";

  function setInputMode(mode) {
    var isBatch = mode === "batch";
    var modeInput = document.getElementById("input_mode");
    var singleCtrl = document.getElementById("single-target-controls");
    var batchCtrl = document.getElementById("batch-target-controls");
    var targetUrlInput = document.getElementById("target_url");
    var singleBtn = document.getElementById("toggle-single-mode");
    var batchBtn = document.getElementById("toggle-batch-mode");
    var form = document.getElementById("scan-control-form");

    if (modeInput) modeInput.value = isBatch ? "batch" : "single";
    if (singleCtrl) {
      singleCtrl.classList.toggle("panel-hidden", isBatch);
      singleCtrl.classList.toggle("panel-visible", !isBatch);
    }
    if (batchCtrl) {
      batchCtrl.classList.toggle("panel-visible", isBatch);
      batchCtrl.classList.toggle("panel-hidden", !isBatch);
    }
    if (targetUrlInput) {
      if (isBatch) {
        targetUrlInput.removeAttribute("required");
      } else {
        targetUrlInput.setAttribute("required", "required");
      }
    }
    if (form) {
      form.setAttribute("hx-post", isBatch ? "/api/scan/batch" : "/api/scan");
    }
    if (singleBtn && batchBtn) {
      batchBtn.classList.toggle("active", isBatch);
      singleBtn.classList.toggle("active", !isBatch);
    }
  }

  function makeEl(tag, className, text) {
    var el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function makeSafeLink(href, className, text) {
    var a = makeEl("a", className, text);
    if (typeof href === "string" && (href.startsWith("/") || href.startsWith("https://") || href.startsWith("http://"))) {
      a.setAttribute("href", href);
    } else {
      a.setAttribute("href", "#");
    }
    a.setAttribute("target", "_blank");
    a.setAttribute("rel", "noopener noreferrer");
    return a;
  }

  function copyTextWithFeedback(btn, text, copiedLabel) {
    if (!navigator.clipboard || !text) return;
    navigator.clipboard.writeText(text).then(function () {
      var orig = btn.textContent;
      btn.textContent = copiedLabel;
      btn.classList.add("copied-ok");
      setTimeout(function () {
        btn.textContent = orig;
        btn.classList.remove("copied-ok");
      }, 1600);
    });
  }

  function downloadHtmlPoC(filename) {
    var safeName = String(filename || "").replace(/[^A-Za-z0-9._-]/g, "");
    if (!safeName) return;
    fetch("/api/poc/" + encodeURIComponent(safeName), { credentials: "same-origin" })
      .then(function (resp) {
        if (!resp.ok) throw new Error("Download failed");
        return resp.blob();
      })
      .then(function (blob) {
        var url = window.URL.createObjectURL(blob);
        var a = document.createElement("a");
        a.href = url;
        a.download = safeName;
        document.body.appendChild(a);
        a.click();
        window.URL.revokeObjectURL(url);
        document.body.removeChild(a);
      })
      .catch(function (err) {
        console.error("Download failed:", err);
      });
  }

  function renderScanResults(data) {
    var dest = document.getElementById("results-area");
    if (!dest) return;
    dest.replaceChildren();

    var panel = makeEl("div", "panel results-panel");
    var header = makeEl("div", "results-header");
    var left = makeEl("div");
    left.appendChild(makeEl("span", "results-title-tag", "Scan Findings"));

    var techWrap = makeEl("div", "tech-badges-row");
    (data.technologies || []).forEach(function (t) {
      techWrap.appendChild(makeEl("span", "tech-badge", t.name || ""));
    });
    left.appendChild(techWrap);

    var right = makeEl("div", "results-risk-box");
    right.appendChild(makeEl("span", "risk-label", "SURFACE RISK:"));
    var riskScore = Number(data.risk_score || 0);
    right.appendChild(
      makeEl("span", riskScore > 50 ? "risk-val risk-high" : "risk-val risk-ok", " " + riskScore + "/100")
    );
    header.appendChild(left);
    header.appendChild(right);
    panel.appendChild(header);

    var counts = data.counts || {};
    var countsRow = makeEl("div", "counts-row");
    countsRow.appendChild(makeEl("span", "cnt-crit", "CRIT: " + (counts.critical || 0)));
    countsRow.appendChild(makeEl("span", "cnt-high", "HIGH: " + (counts.high || 0)));
    countsRow.appendChild(makeEl("span", "cnt-med", "MED: " + (counts.medium || 0)));
    countsRow.appendChild(makeEl("span", "cnt-low", "LOW: " + (counts.low || 0)));
    countsRow.appendChild(makeEl("span", "cnt-vendor", "VENDOR NOTICES: " + (counts.vendor || 0)));
    panel.appendChild(countsRow);

    var actionable = data.actionable_findings || [];
    panel.appendChild(
      makeEl("div", "section-a-title", "Actionable Vulnerabilities (" + actionable.length + ")")
    );

    var grid = makeEl("div", "results-grid results-grid-flex");
    var table = makeEl("table");
    var thead = makeEl("thead");
    var headRow = makeEl("tr");
    [
      ["SEV", "col-w-11"],
      ["CAT", "col-w-14"],
      ["FINDING & cURL PoC", ""],
      ["TARGET ENDPOINT", "col-w-25"],
      ["CONF", "col-w-9"],
    ].forEach(function (col) {
      headRow.appendChild(makeEl("th", col[1], col[0]));
    });
    thead.appendChild(headRow);
    table.appendChild(thead);

    var tbody = makeEl("tbody");
    if (actionable.length === 0) {
      var emptyTr = makeEl("tr");
      var emptyTd = makeEl("td", "empty-results-cell", "No actionable vulnerabilities detected. Review VIDS Report.");
      emptyTd.setAttribute("colspan", "5");
      emptyTr.appendChild(emptyTd);
      tbody.appendChild(emptyTr);
    } else {
      actionable.forEach(function (f) {
        var tr = makeEl("tr");
        var sev = String(f.severity || "INFO");
        tr.appendChild(makeEl("td", "col-sev sev-" + sev.toLowerCase(), "[" + sev + "]"));
        tr.appendChild(makeEl("td", "col-cat", "[" + String(f.category || "") + "]"));

        var titleTd = makeEl("td", "col-title");
        titleTd.appendChild(makeEl("div", "", f.title || ""));
        var actions = makeEl("div", "poc-actions-row");

        var curlBtn = makeEl("button", "btn btn-poc", "Copy cURL");
        curlBtn.type = "button";
        curlBtn.addEventListener("click", function () {
          copyTextWithFeedback(curlBtn, f.curl_command || "", "Copied");
        });
        actions.appendChild(curlBtn);

        if (f.html_poc_content) {
          var copyHtmlBtn = makeEl("button", "btn btn-poc", "Copy HTML PoC");
          copyHtmlBtn.type = "button";
          copyHtmlBtn.addEventListener("click", function () {
            copyTextWithFeedback(copyHtmlBtn, f.html_poc_content || "", "Copied");
          });
          actions.appendChild(copyHtmlBtn);
        }
        if (f.html_poc) {
          var dlBtn = makeEl("button", "btn btn-poc", "Download HTML PoC");
          dlBtn.type = "button";
          dlBtn.addEventListener("click", function () {
            downloadHtmlPoC(f.html_poc);
          });
          actions.appendChild(dlBtn);
        }

        var det = makeEl("details", "poc-details");
        det.appendChild(makeEl("summary", "pointer", "Command"));
        det.appendChild(makeEl("div", "poc-cmd-box", f.curl_command || ""));
        actions.appendChild(det);

        titleTd.appendChild(actions);
        tr.appendChild(titleTd);

        var ep = String(f.endpoint || "");
        var epDisplay = ep.length > 36 ? ep.slice(0, 33) + "..." : ep;
        tr.appendChild(makeEl("td", "col-path", epDisplay));
        tr.appendChild(makeEl("td", "col-conf", String(f.confidence !== undefined ? f.confidence : 1.0)));
        tbody.appendChild(tr);
      });
    }
    table.appendChild(tbody);
    grid.appendChild(table);

    var vendors = data.vendor_findings || [];
    if (vendors.length > 0) {
      var vDet = makeEl("details", "vendor-details");
      var vSum = makeEl("summary", "vendor-summary");
      vSum.appendChild(makeEl("span", "", "Third-Party & Vendor Observations (" + vendors.length + ")"));
      vSum.appendChild(makeEl("span", "vendor-toggle-hint", "Toggle"));
      vDet.appendChild(vSum);
      var vTable = makeEl("table", "vendor-table");
      var vHead = makeEl("thead");
      var vHeadTr = makeEl("tr", "vendor-head-row");
      ["VENDOR", "OBSERVATION", "TARGET / ASSET", "OPERATIONAL ASSESSMENT"].forEach(function (h) {
        vHeadTr.appendChild(makeEl("th", "", h));
      });
      vHead.appendChild(vHeadTr);
      vTable.appendChild(vHead);

      var vBody = makeEl("tbody");
      vendors.forEach(function (vf) {
        var vtr = makeEl("tr", "vendor-row");
        vtr.appendChild(makeEl("td", "vendor-name", vf.vendor || ""));
        vtr.appendChild(makeEl("td", "", vf.title || ""));
        vtr.appendChild(makeEl("td", "vendor-asset", vf.asset || ""));
        vtr.appendChild(makeEl("td", "vendor-assess", vf.assessment || ""));
        vBody.appendChild(vtr);
      });
      vTable.appendChild(vBody);
      vDet.appendChild(vTable);
      grid.appendChild(vDet);
    }

    panel.appendChild(grid);

    var footer = makeEl("div", "report-generation report-footer");
    var btnRow = makeEl("div", "export-btn-row");
    btnRow.appendChild(
      makeSafeLink(
        data.report_url || "/api/export/report-latest",
        "btn btn-download",
        data.report_file ? "VIDS PDF Report" : "Generate PDF Report"
      )
    );
    btnRow.appendChild(makeSafeLink("/api/export/stix", "btn", "STIX 2.1"));
    btnRow.appendChild(makeSafeLink("/api/export/taxii", "btn", "TAXII 2.1"));
    btnRow.appendChild(makeSafeLink("/api/export/sarif", "btn", "SARIF"));
    btnRow.appendChild(makeSafeLink(data.markdown_url || "/api/export/markdown", "btn", "Markdown Triage"));
    btnRow.appendChild(makeSafeLink("/api/export/batch-zip", "btn btn-batch-export", "Batch ZIP"));
    footer.appendChild(btnRow);
    panel.appendChild(footer);

    dest.appendChild(panel);
  }

  function renderBatchResults(data) {
    var dest = document.getElementById("results-area");
    if (!dest) return;
    dest.replaceChildren();

    var panel = makeEl("div", "panel results-panel");
    var header = makeEl("div", "results-header");
    var left = makeEl("div");
    left.appendChild(
      makeEl("span", "results-title-tag", "Batch Scan Summary (" + (data.total_targets || 0) + " Targets)")
    );
    var right = makeEl("div", "results-risk-box");
    right.appendChild(makeEl("span", "risk-label", "MEAN RISK:"));
    var avgRisk = Number(data.avg_risk || 15);
    right.appendChild(
      makeEl("span", avgRisk > 50 ? "risk-val risk-high" : "risk-val risk-ok", " " + avgRisk + "/100")
    );
    header.appendChild(left);
    header.appendChild(right);
    panel.appendChild(header);

    var totalTargets = Number(data.total_targets || 0);
    var summaryRow = makeEl("div", "counts-row");
    summaryRow.appendChild(makeEl("span", "cnt-low", "TARGETS AUDITED: " + totalTargets));
    summaryRow.appendChild(makeEl("span", "cnt-med", "TOTAL FINDINGS: " + Number(data.total_findings || 0)));
    summaryRow.appendChild(
      makeEl("span", "cnt-success", "ISOLATED ARTIFACT FOLDERS: Output/Targ001 .. Output/Targ" + String(totalTargets).padStart(3, "0"))
    );
    panel.appendChild(summaryRow);

    var grid = makeEl("div", "results-grid results-grid-flex");
    var table = makeEl("table");
    var thead = makeEl("thead");
    var headTr = makeEl("tr");
    ["DIRECTORY", "TARGET DOMAIN", "GENERATED ARTIFACTS (.MD & .PDF)", "FINDINGS", "RISK"].forEach(function (h) {
      headTr.appendChild(makeEl("th", "", h));
    });
    thead.appendChild(headTr);
    table.appendChild(thead);

    var tbody = makeEl("tbody");
    var targets = data.targets || [];
    if (targets.length === 0) {
      var emptyTr = makeEl("tr");
      var emptyTd = makeEl("td", "empty-results-cell", "No batch targets processed.");
      emptyTd.setAttribute("colspan", "5");
      emptyTr.appendChild(emptyTd);
      tbody.appendChild(emptyTr);
    } else {
      targets.forEach(function (r) {
        var tr = makeEl("tr");
        tr.appendChild(makeEl("td", "col-sev risk-ok", "Output/" + (r.target_folder || "") + "/"));
        tr.appendChild(makeEl("td", "col-path", r.target_url || ""));
        var artTd = makeEl("td", "col-title");
        var d1 = makeEl("div");
        d1.appendChild(makeSafeLink(r.markdown_url || "/api/export/markdown", "", r.markdown_file || "Triage MD"));
        var d2 = makeEl("div");
        d2.appendChild(makeSafeLink(r.pdf_url || "/api/export/report-latest", "", r.pdf_file || "VIDS PDF"));
        artTd.appendChild(d1);
        artTd.appendChild(d2);
        tr.appendChild(artTd);
        tr.appendChild(makeEl("td", "col-conf", String(r.findings_count || 0)));
        var rScore = Number(r.risk_score || 15);
        tr.appendChild(makeEl("td", rScore > 50 ? "col-conf risk-high" : "col-conf risk-ok", rScore + "/100"));
        tbody.appendChild(tr);
      });
    }
    table.appendChild(tbody);
    grid.appendChild(table);
    panel.appendChild(grid);

    var footer = makeEl("div", "report-generation report-footer");
    var btnRow = makeEl("div", "export-btn-row");
    btnRow.appendChild(makeSafeLink("/api/export/batch-zip", "btn btn-download btn-batch-export", "Batch ZIP"));
    btnRow.appendChild(makeSafeLink("/api/export/report-latest", "btn", "VIDS PDF Report"));
    btnRow.appendChild(makeSafeLink("/api/export/stix", "btn", "STIX 2.1"));
    btnRow.appendChild(makeSafeLink("/api/export/taxii", "btn", "TAXII 2.1"));
    btnRow.appendChild(makeSafeLink("/api/export/sarif", "btn", "SARIF"));
    btnRow.appendChild(makeSafeLink("/api/export/markdown", "btn", "Markdown Triage"));
    footer.appendChild(btnRow);
    panel.appendChild(footer);

    dest.appendChild(panel);
  }

  function appendLogLine(level, message) {
    var logsArea = document.getElementById("logs-area");
    if (!logsArea) return;
    var safeLevel = String(level || "info").toLowerCase().replace(/[^a-z0-9_-]/g, "") || "info";
    var div = makeEl("div", "log-entry " + safeLevel, "[" + safeLevel.toUpperCase() + "] " + String(message || ""));
    logsArea.appendChild(div);
    logsArea.scrollTop = logsArea.scrollHeight;
  }

  window.activeEventSource = null;

  window.connectSSE = function () {
    if (!document.getElementById("logs-area")) return;
    if (window.activeEventSource) {
      window.activeEventSource.close();
    }

    var evtSource = new EventSource("/api/stream-logs-sse");
    window.activeEventSource = evtSource;

    var badge = document.getElementById("sse-badge");

    evtSource.onopen = function () {
      if (badge) {
        badge.classList.remove("sse-reconnecting");
        badge.classList.add("sse-connected");
        badge.textContent = "SSE CONNECTED";
      }
    };

    evtSource.onmessage = function (e) {
      if (!e.data || e.data.trim() === "") return;
      try {
        var payload = JSON.parse(e.data);
        if (payload && payload.type === "scan_results") {
          renderScanResults(payload);
        } else if (payload && payload.type === "batch_results") {
          renderBatchResults(payload);
        } else if (payload && payload.type === "log") {
          appendLogLine(payload.level, payload.message);
        } else {
          appendLogLine("info", e.data);
        }
      } catch (_err) {
        appendLogLine("info", e.data);
      }
    };

    evtSource.onerror = function () {
      if (badge) {
        badge.classList.remove("sse-connected");
        badge.classList.add("sse-reconnecting");
        badge.textContent = "SSE RECONNECTING...";
      }
    };
  };

  document.addEventListener("DOMContentLoaded", function () {
    var modePanel = document.getElementById("scan-mode-panel");
    if (modePanel) {
      modePanel.addEventListener("click", function (ev) {
        var btn = ev.target.closest(".mode-toggle-btn");
        if (btn && btn.dataset && btn.dataset.mode) {
          setInputMode(btn.dataset.mode);
        }
      });
    }
    document.body.addEventListener("scanEngaged", function () {
      window.connectSSE();
    });
    window.connectSSE();
  });
})();
