document.addEventListener("DOMContentLoaded", () => {
  // 1. Sample URL quick-fill chips on Home page
  const urlInput = document.getElementById("urlInput");
  const sampleChips = document.querySelectorAll("[data-sample-url]");
  sampleChips.forEach((chip) => {
    chip.addEventListener("click", () => {
      if (!urlInput) return;
      urlInput.value = chip.getAttribute("data-sample-url") || "";
      urlInput.focus();
    });
  });

  // 2. Scan form progress overlay animation
  const scanForm = document.getElementById("scanForm");
  const scanOverlay = document.getElementById("scanOverlay");
  const scanStepText = document.getElementById("scanStepText");
  const scanProgressBar = document.getElementById("scanProgressBar");

  if (scanForm && scanOverlay) {
    scanForm.addEventListener("submit", (event) => {
      const value = urlInput ? urlInput.value.trim() : "";
      if (!value) {
        event.preventDefault();
        if (urlInput) urlInput.focus();
        return;
      }

      event.preventDefault();
      scanOverlay.classList.add("active");

      const steps = [
        { pct: 22, text: "Validating URL syntax and SSRF safety..." },
        { pct: 48, text: "Inspecting HTTPS, IP literals, and subdomains..." },
        { pct: 74, text: "Scanning phishing keywords and lookalike patterns..." },
        { pct: 95, text: "Checking threat intelligence & computing risk score..." },
      ];

      let stepIndex = 0;
      const runStep = () => {
        if (stepIndex < steps.length) {
          const current = steps[stepIndex];
          if (scanStepText) scanStepText.textContent = current.text;
          if (scanProgressBar) scanProgressBar.style.width = `${current.pct}%`;
          stepIndex += 1;
          setTimeout(runStep, 220);
        } else {
          scanForm.submit();
        }
      };
      runStep();
    });
  }

  // 3. Animate circular risk score gauge on Result page
  const gaugeProgress = document.getElementById("riskGaugeProgress");
  if (gaugeProgress) {
    const score = Number(gaugeProgress.getAttribute("data-score") || 0);
    const radius = Number(gaugeProgress.getAttribute("r") || 78);
    const circumference = 2 * Math.PI * radius;
    gaugeProgress.style.strokeDasharray = `${circumference}`;
    gaugeProgress.style.strokeDashoffset = `${circumference}`;

    requestAnimationFrame(() => {
      setTimeout(() => {
        const offset = circumference - (Math.min(100, Math.max(0, score)) / 100) * circumference;
        gaugeProgress.style.strokeDashoffset = `${offset}`;
      }, 90);
    });
  }

  // 4. Copy structured scan report button
  const copyReportBtn = document.getElementById("copyReportBtn");
  const reportTextData = document.getElementById("reportTextData");
  if (copyReportBtn && reportTextData) {
    copyReportBtn.addEventListener("click", async () => {
      const text = reportTextData.textContent || "";
      try {
        await navigator.clipboard.writeText(text.trim());
        const originalHtml = copyReportBtn.innerHTML;
        copyReportBtn.innerHTML = '<i class="fa-solid fa-check me-2"></i>Copied Report!';
        copyReportBtn.classList.add("btn-success");
        setTimeout(() => {
          copyReportBtn.innerHTML = originalHtml;
          copyReportBtn.classList.remove("btn-success");
        }, 2200);
      } catch (_err) {
        alert("Unable to copy automatically. Please use Download PDF Report instead.");
      }
    });
  }

  // 5. Confirmation on Clear History form
  const clearHistoryForm = document.getElementById("clearHistoryForm");
  if (clearHistoryForm) {
    clearHistoryForm.addEventListener("submit", (event) => {
      const confirmed = window.confirm(
        "Are you sure you want to permanently clear all saved scan history?"
      );
      if (!confirmed) {
        event.preventDefault();
      }
    });
  }

  // 6. Bulk Scanner: Load Sample Batch
  const fillSampleBatchBtn = document.getElementById("fillSampleBatchBtn");
  const bulkUrlsInput = document.getElementById("bulkUrlsInput");
  if (fillSampleBatchBtn && bulkUrlsInput) {
    fillSampleBatchBtn.addEventListener("click", () => {
      bulkUrlsInput.value = [
        "https://example.com/login",
        "http://bit.ly/3xAccountLogin",
        "https://paypa1-secure-verify.tk/signin",
        "http://192.168.1.50/paypal-verify-account/login.php",
        "https://accounts.google.com@evil-login-check.xyz/auth",
      ].join("\n");
      bulkUrlsInput.focus();
    });
  }

  // 7. Message Link Extractor
  const fillSampleMessageBtn = document.getElementById("fillSampleMessageBtn");
  const messageTextInput = document.getElementById("messageTextInput");
  const extractLinksBtn = document.getElementById("extractLinksBtn");
  const extractedLinksContainer = document.getElementById("extractedLinksContainer");
  const extractedLinksCount = document.getElementById("extractedLinksCount");
  const extractedLinksList = document.getElementById("extractedLinksList");
  const extractedBulkHiddenInput = document.getElementById("extractedBulkHiddenInput");

  if (fillSampleMessageBtn && messageTextInput) {
    fillSampleMessageBtn.addEventListener("click", () => {
      messageTextInput.value =
        "Security Alert: Unusual sign-in detected on your account. " +
        "Confirm immediately at https://paypa1-secure-verify.tk/signin or visit backup portal " +
        "http://bit.ly/3xAccountLogin to avoid suspension. Official help: https://example.com/login";
      messageTextInput.focus();
    });
  }

  if (extractLinksBtn && messageTextInput && extractedLinksContainer) {
    extractLinksBtn.addEventListener("click", async () => {
      const text = messageTextInput.value.trim();
      if (!text) {
        alert("Please paste an email or SMS message first.");
        messageTextInput.focus();
        return;
      }

      extractLinksBtn.disabled = true;
      try {
        const resp = await fetch("/api/extract-links", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text }),
        });
        const data = await resp.json();
        if (!resp.ok) {
          alert(data.error || "Unable to extract links.");
          return;
        }

        const urls = data.urls || [];
        extractedLinksContainer.classList.remove("d-none");
        extractedLinksList.innerHTML = "";

        if (urls.length === 0) {
          extractedLinksCount.textContent = "No http(s) URLs found in the pasted text.";
          if (extractedBulkHiddenInput) extractedBulkHiddenInput.value = "";
          const scanAllForm = document.getElementById("scanExtractedBulkForm");
          if (scanAllForm) scanAllForm.classList.add("d-none");
          return;
        }

        const scanAllForm = document.getElementById("scanExtractedBulkForm");
        if (scanAllForm) scanAllForm.classList.remove("d-none");
        if (extractedBulkHiddenInput) extractedBulkHiddenInput.value = urls.join("\n");
        extractedLinksCount.textContent = `Extracted ${urls.length} link(s) safely:`;

        urls.forEach((extractedUrl) => {
          const row = document.createElement("div");
          row.className =
            "d-flex flex-wrap justify-content-between align-items-center gap-2 p-2 rounded-3 bg-dark bg-opacity-50 border border-secondary border-opacity-25";

          const codeSpan = document.createElement("span");
          codeSpan.className = "font-mono small text-break text-light";
          codeSpan.textContent = extractedUrl;

          const miniForm = document.createElement("form");
          miniForm.action = "/scan";
          miniForm.method = "POST";

          const hidden = document.createElement("input");
          hidden.type = "hidden";
          hidden.name = "url";
          hidden.value = extractedUrl;

          const btn = document.createElement("button");
          btn.type = "submit";
          btn.className = "btn btn-cyber-outline btn-sm";
          btn.innerHTML = '<i class="fa-solid fa-radar me-1"></i>Scan Link';

          miniForm.appendChild(hidden);
          miniForm.appendChild(btn);
          row.appendChild(codeSpan);
          row.appendChild(miniForm);
          extractedLinksList.appendChild(row);
        });
      } catch (_err) {
        alert("Network error while extracting links.");
      } finally {
        extractLinksBtn.disabled = false;
      }
    });
  }

  // 8. History Live Search & Risk Tier Filter
  const historySearchInput = document.getElementById("historySearchInput");
  const historyRiskFilter = document.getElementById("historyRiskFilter");
  const historyTable = document.getElementById("historyTable");
  const historyVisibleCount = document.getElementById("historyVisibleCount");

  if (historySearchInput && historyRiskFilter && historyTable) {
    const filterHistory = () => {
      const query = historySearchInput.value.trim().toLowerCase();
      const risk = historyRiskFilter.value;
      const rows = historyTable.querySelectorAll("tbody tr");
      let visible = 0;

      rows.forEach((row) => {
        const urlVal = row.getAttribute("data-url") || "";
        const domainVal = row.getAttribute("data-domain") || "";
        const riskVal = row.getAttribute("data-risk") || "";
        const matchesQuery = !query || urlVal.includes(query) || domainVal.includes(query);
        const matchesRisk = risk === "ALL" || riskVal === risk;

        if (matchesQuery && matchesRisk) {
          row.classList.remove("d-none");
          visible += 1;
        } else {
          row.classList.add("d-none");
        }
      });

      if (historyVisibleCount) {
        historyVisibleCount.textContent = String(visible);
      }
    };

    historySearchInput.addEventListener("input", filterHistory);
    historyRiskFilter.addEventListener("change", filterHistory);
  }

  // 9. Interactive Spot-the-Fake-Login Quiz
  const quizApp = document.getElementById("quizApp");
  if (quizApp) {
    const questions = [
      {
        context: "Email Alert: 'Your PayPal account has limited access. Sign in to restore.'",
        url: "https://paypal.com.account-verify-support.tk/signin",
        answer: "phish",
        explanation:
          "Fake! Even though 'paypal.com' appears at the start and it uses HTTPS, the true registered domain is 'account-verify-support.tk' on a risky .tk TLD.",
      },
      {
        context: "Saved Bookmark: Standard sign-in page for Google Accounts.",
        url: "https://accounts.google.com/signin/v2/identifier",
        answer: "safe",
        explanation:
          "Legitimate! The registered domain is 'google.com' with official subdomain 'accounts.google.com' and HTTPS.",
      },
      {
        context: "SMS Message: 'Bank security notice — verify OTP immediately.'",
        url: "http://198.51.100.42/chase-verify/login.php",
        answer: "phish",
        explanation:
          "Fake! Legitimate banks never host public login portals on raw IP addresses over unencrypted HTTP.",
      },
      {
        context: "Support Ticket: 'Click below to unlock your Microsoft 365 inbox.'",
        url: "https://login.micr0soft-support.xyz/auth",
        answer: "phish",
        explanation:
          "Fake! Notice the zero '0' replacing 'o' in 'micr0soft' (typosquatting) combined with a high-risk '.xyz' TLD.",
      },
      {
        context: "Developer Portal: Navigating directly to GitHub sign-in.",
        url: "https://github.com/login",
        answer: "safe",
        explanation:
          "Legitimate! Having '/login' in the path is completely normal when the registered domain ('github.com') is authentic.",
      },
      {
        context: "Chat Link: 'Claim your cloud storage reward by signing in here.'",
        url: "https://drive.google.com@storage-claim-portal.top/login",
        answer: "phish",
        explanation:
          "Fake! The '@' trick makes browsers treat 'drive.google.com' as a username and actually connect to 'storage-claim-portal.top'.",
      },
    ];

    let idx = 0;
    let score = 0;

    const progressLabel = document.getElementById("quizProgressLabel");
    const scoreLabel = document.getElementById("quizScoreLabel");
    const progressBar = document.getElementById("quizProgressBar");
    const scenarioContext = document.getElementById("quizScenarioContext");
    const urlDisplay = document.getElementById("quizUrlDisplay");
    const feedback = document.getElementById("quizFeedback");
    const nextBtn = document.getElementById("quizNextBtn");
    const questionArea = document.getElementById("quizQuestionArea");
    const summaryArea = document.getElementById("quizSummaryArea");
    const finalText = document.getElementById("quizFinalText");
    const restartBtn = document.getElementById("quizRestartBtn");
    const choiceBtns = document.querySelectorAll(".quiz-choice-btn");

    const renderQuestion = () => {
      const q = questions[idx];
      progressLabel.textContent = `Question ${idx + 1} of ${questions.length}`;
      scoreLabel.textContent = `Score: ${score} / ${idx}`;
      progressBar.style.width = `${Math.round(((idx + 1) / questions.length) * 100)}%`;
      scenarioContext.textContent = q.context;
      urlDisplay.textContent = q.url;
      feedback.className = "d-none p-3 rounded-3 mb-3";
      feedback.textContent = "";
      nextBtn.classList.add("d-none");
      choiceBtns.forEach((b) => {
        b.disabled = false;
      });
    };

    choiceBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        const chosen = btn.getAttribute("data-choice");
        const q = questions[idx];
        const correct = chosen === q.answer;
        if (correct) score += 1;

        choiceBtns.forEach((b) => {
          b.disabled = true;
        });

        feedback.className = correct
          ? "p-3 rounded-3 mb-3 bg-success bg-opacity-10 border border-success border-opacity-50 text-light"
          : "p-3 rounded-3 mb-3 bg-danger bg-opacity-10 border border-danger border-opacity-50 text-light";
        feedback.innerHTML = `<strong>${correct ? "Correct!" : "Watch out!"}</strong> ${q.explanation}`;
        scoreLabel.textContent = `Score: ${score} / ${idx + 1}`;
        nextBtn.textContent = idx === questions.length - 1 ? "See Final Score" : "Next Question";
        nextBtn.classList.remove("d-none");
      });
    });

    nextBtn.addEventListener("click", () => {
      idx += 1;
      if (idx < questions.length) {
        renderQuestion();
      } else {
        questionArea.classList.add("d-none");
        summaryArea.classList.remove("d-none");
        finalText.textContent = `You scored ${score} out of ${questions.length} (${Math.round(
          (score / questions.length) * 100
        )}%). Always inspect the true registered domain before signing in!`;
      }
    });

    if (restartBtn) {
      restartBtn.addEventListener("click", () => {
        idx = 0;
        score = 0;
        summaryArea.classList.add("d-none");
        questionArea.classList.remove("d-none");
        renderQuestion();
      });
    }

    renderQuestion();
  }
});
