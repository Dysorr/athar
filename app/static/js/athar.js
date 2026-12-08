(function () {
  "use strict";

  // 1. Service health check button on Overview page
  var healthBtn = document.querySelector("[data-health-check]");
  var healthOut = document.querySelector("[data-health-output]");
  if (healthBtn && healthOut) {
    var valueEl = healthOut.querySelector(".health-value");
    var endpoint = healthBtn.getAttribute("data-health-url") || "/health";

    healthBtn.addEventListener("click", function () {
      healthBtn.disabled = true;
      healthOut.setAttribute("data-state", "loading");
      if (valueEl) {
        valueEl.textContent = "Checking service health...";
      }

      fetch(endpoint, { headers: { Accept: "application/json" } })
        .then(function (response) {
          return response.json().then(function (data) {
            return { ok: response.ok, status: response.status, data: data };
          });
        })
        .then(function (result) {
          healthOut.setAttribute("data-state", result.ok ? "ok" : "error");
          if (valueEl) {
            valueEl.textContent =
              "HTTP " +
              result.status +
              " — status=" +
              result.data.status +
              ", service=" +
              result.data.service +
              ", database=" +
              result.data.database +
              ", version=" +
              result.data.version;
          }
        })
        .catch(function () {
          healthOut.setAttribute("data-state", "error");
          if (valueEl) {
            valueEl.textContent = "Unable to reach the health endpoint.";
          }
        })
        .finally(function () {
          healthBtn.disabled = false;
        });
    });
  }

  // 2. Functional copy-to-clipboard buttons for SHA-256 and chain head hashes
  var copyButtons = document.querySelectorAll("[data-copy-text]");
  copyButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var text = btn.getAttribute("data-copy-text") || "";
      var statusEl = btn.parentElement ? btn.parentElement.querySelector(".copy-status") : null;

      function showStatus(msg) {
        if (!statusEl) return;
        statusEl.textContent = msg;
        window.setTimeout(function () {
          if (statusEl.textContent === msg) {
            statusEl.textContent = "";
          }
        }, 2400);
      }

      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard
          .writeText(text)
          .then(function () {
            showStatus("Copied");
          })
          .catch(function () {
            showStatus("Copy failed");
          });
      } else {
        var area = document.createElement("textarea");
        area.value = text;
        area.setAttribute("readonly", "");
        area.style.position = "absolute";
        area.style.left = "-9999px";
        document.body.appendChild(area);
        area.select();
        try {
          document.execCommand("copy");
          showStatus("Copied");
        } catch (_err) {
          showStatus("Copy failed");
        }
        document.body.removeChild(area);
      }
    });
  });

  // 3. Prevent accidental duplicate form submissions
  var forms = document.querySelectorAll("form");
  forms.forEach(function (form) {
    if ((form.getAttribute("method") || "get").toLowerCase() !== "post") {
      return;
    }
    form.addEventListener("submit", function (event) {
      if (form.getAttribute("data-submitting") === "true") {
        event.preventDefault();
        return;
      }
      form.setAttribute("data-submitting", "true");
      form.setAttribute("aria-busy", "true");
      var submitButtons = form.querySelectorAll('button[type="submit"], input[type="submit"]');
      submitButtons.forEach(function (btn) {
        btn.disabled = true;
        var loadingText = btn.getAttribute("data-loading-text");
        if (loadingText && btn.tagName === "BUTTON") {
          btn.textContent = loadingText;
        }
      });
    });
  });

  // 4. Printable report trigger
  var printButtons = document.querySelectorAll("[data-print-page]");
  printButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      window.print();
    });
  });
})();
