(function () {
  "use strict";

  function bindPasswordToggles() {
    var toggles = document.querySelectorAll("[data-toggle-target]");
    toggles.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var targetId = btn.getAttribute("data-toggle-target");
        if (!targetId) return;
        var input = document.getElementById(targetId);
        if (!input) return;
        var reveal = input.getAttribute("type") === "password";
        input.setAttribute("type", reveal ? "text" : "password");
        btn.textContent = reveal ? "[HIDE]" : "[SHOW]";
        btn.setAttribute("aria-pressed", reveal ? "true" : "false");
      });
    });
  }

  function updateRuleState(el, ok) {
    if (!el) return;
    el.classList.toggle("pw-ok", Boolean(ok));
    el.classList.toggle("pw-pending", !ok);
  }

  function bindPasswordPolicyChecklist() {
    var forms = document.querySelectorAll("[data-pw-validate]");
    forms.forEach(function (form) {
      var pwId = form.getAttribute("data-pw-input") || "password";
      var confirmId = form.getAttribute("data-pw-confirm") || "confirm_password";
      var pwInput = document.getElementById(pwId);
      var confirmInput = document.getElementById(confirmId);
      if (!pwInput) return;

      var ruleLen = form.querySelector('[data-pw-rule="length"]');
      var ruleCase = form.querySelector('[data-pw-rule="case"]');
      var ruleDigit = form.querySelector('[data-pw-rule="digit"]');
      var ruleSymbol = form.querySelector('[data-pw-rule="symbol"]');
      var ruleMatch = form.querySelector('[data-pw-rule="match"]');
      var meterText = form.querySelector("[data-pw-strength]");

      function evaluate() {
        var val = pwInput.value || "";
        var confirmVal = confirmInput ? (confirmInput.value || "") : "";
        var okLen = val.length >= 12;
        var okCase = /[A-Z]/.test(val) && /[a-z]/.test(val);
        var okDigit = /[0-9]/.test(val);
        var okSymbol = /[^A-Za-z0-9\s]/.test(val);
        var okMatch = Boolean(val) && val === confirmVal;

        updateRuleState(ruleLen, okLen);
        updateRuleState(ruleCase, okCase);
        updateRuleState(ruleDigit, okDigit);
        updateRuleState(ruleSymbol, okSymbol);
        updateRuleState(ruleMatch, okMatch);

        if (meterText) {
          var score = (okLen ? 1 : 0) + (okCase ? 1 : 0) + (okDigit ? 1 : 0) + (okSymbol ? 1 : 0);
          if (!val) {
            meterText.textContent = "STRENGTH: AWAITING INPUT";
            meterText.className = "pw-strength-badge pw-strength-idle";
          } else if (score === 4 && okMatch) {
            meterText.textContent = "STRENGTH: ENTERPRISE POLICY SATISFIED";
            meterText.className = "pw-strength-badge pw-strength-strong";
          } else if (score >= 3) {
            meterText.textContent = "STRENGTH: MODERATE — COMPLETE ALL CHECKS";
            meterText.className = "pw-strength-badge pw-strength-warn";
          } else {
            meterText.textContent = "STRENGTH: INSUFFICIENT";
            meterText.className = "pw-strength-badge pw-strength-weak";
          }
        }
      }

      pwInput.addEventListener("input", evaluate);
      if (confirmInput) {
        confirmInput.addEventListener("input", evaluate);
      }
      evaluate();
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    bindPasswordToggles();
    bindPasswordPolicyChecklist();
  });
})();
