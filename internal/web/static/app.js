(function () {
  "use strict";

  const THEME_KEY = "logccino-theme";

  function applyTheme(theme) {
    if (theme === "light") {
      document.documentElement.setAttribute("data-theme", "light");
    } else {
      document.documentElement.removeAttribute("data-theme");
    }
    const sun = document.getElementById("theme-icon-sun");
    const moon = document.getElementById("theme-icon-moon");
    if (sun && moon) {
      sun.style.display = theme === "light" ? "none" : "block";
      moon.style.display = theme === "light" ? "block" : "none";
    }
  }

  function initTheme() {
    const saved = localStorage.getItem(THEME_KEY) || "dark";
    applyTheme(saved);
    const btn = document.getElementById("theme-toggle-btn");
    if (btn) {
      btn.addEventListener("click", function () {
        const current = document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
        const next = current === "light" ? "dark" : "light";
        localStorage.setItem(THEME_KEY, next);
        applyTheme(next);
      });
    }
  }

  function toast(type, title, message) {
    const container = document.getElementById("toast-container");
    if (!container) return;
    const el = document.createElement("div");
    el.className = "toast " + (type ? "toast-" + type : "");
    const titleEl = document.createElement("div");
    titleEl.className = "toast-title";
    titleEl.textContent = title;
    const msgEl = document.createElement("div");
    msgEl.className = "toast-msg";
    msgEl.textContent = message;
    el.appendChild(titleEl);
    el.appendChild(msgEl);
    container.appendChild(el);
    setTimeout(function () {
      el.remove();
    }, 5500);
  }

  function initMobileSidebar() {
    const btn = document.getElementById("mobile-menu-btn");
    const sidebar = document.getElementById("app-sidebar");
    const backdrop = document.getElementById("sidebar-backdrop");
    if (!btn || !sidebar || !backdrop) return;
    function close() {
      sidebar.classList.remove("open");
      backdrop.classList.remove("open");
    }
    btn.addEventListener("click", function () {
      sidebar.classList.toggle("open");
      backdrop.classList.toggle("open");
    });
    backdrop.addEventListener("click", close);
  }

  function initTabs() {
    document.querySelectorAll("[data-tabs]").forEach(function (group) {
      const buttons = group.querySelectorAll("[data-tab-target]");
      const panels = group.querySelectorAll("[data-tab-panel]");
      buttons.forEach(function (btn) {
        btn.addEventListener("click", function () {
          const target = btn.getAttribute("data-tab-target");
          buttons.forEach(function (b) { b.classList.remove("active"); });
          panels.forEach(function (p) {
            if (p.getAttribute("data-tab-panel") === target) {
              p.classList.add("active");
            } else {
              p.classList.remove("active");
            }
          });
          btn.classList.add("active");
        });
      });
    });
  }

  function initCopyButtons() {
    document.querySelectorAll("[data-copy]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const targetId = btn.getAttribute("data-copy");
        let text = btn.getAttribute("data-copy-text") || "";
        if (!text && targetId) {
          const el = document.getElementById(targetId);
          if (el) text = el.textContent || "";
        }
        if (!text) return;
        navigator.clipboard.writeText(text).then(function () {
          const orig = btn.textContent;
          btn.textContent = "Copied";
          setTimeout(function () { btn.textContent = orig; }, 1600);
        });
      });
    });
  }

  function initTableFilters() {
    document.querySelectorAll("[data-filter-table]").forEach(function (container) {
      const tableId = container.getAttribute("data-filter-table");
      const table = document.getElementById(tableId);
      if (!table) return;
      const scopeRoot = container.closest("[data-tab-panel]") || document;
      const rows = Array.from(table.querySelectorAll("tbody tr[data-row]"));
      const tiles = Array.from(scopeRoot.querySelectorAll(".matrix-tile[data-row]"));
      const cols = Array.from(scopeRoot.querySelectorAll(".matrix-col"));
      const searchInput = container.querySelector("[data-filter-search]");
      const selects = Array.from(container.querySelectorAll("select[data-filter-attr]"));
      const counter = container.querySelector("[data-filter-count]");

      function matchesItem(el, q) {
        let match = true;
        if (q) {
          const txt = (el.textContent || "").toLowerCase();
          if (txt.indexOf(q) === -1) match = false;
        }
        if (match) {
          selects.forEach(function (sel) {
            const attr = sel.getAttribute("data-filter-attr");
            const want = sel.value.trim().toLowerCase();
            if (want && want !== "all") {
              const actual = (el.getAttribute("data-" + attr) || "").toLowerCase();
              if (actual !== want) match = false;
            }
          });
        }
        return match;
      }

      function applyFilters() {
        const q = searchInput ? searchInput.value.trim().toLowerCase() : "";
        let visible = 0;
        rows.forEach(function (row) {
          const match = matchesItem(row, q);
          row.style.display = match ? "" : "none";
          if (match) visible++;
        });
        tiles.forEach(function (tile) {
          const match = matchesItem(tile, q);
          tile.style.display = match ? "" : "none";
        });
        cols.forEach(function (col) {
          const colTiles = Array.from(col.querySelectorAll(".matrix-tile[data-row]"));
          const anyVisible = colTiles.some(function (t) { return t.style.display !== "none"; });
          col.style.display = anyVisible ? "" : "none";
        });
        if (counter) {
          counter.textContent = visible + " / " + rows.length;
        }
      }

      if (searchInput) {
        searchInput.addEventListener("input", applyFilters);
      }
      selects.forEach(function (sel) {
        sel.addEventListener("change", applyFilters);
      });

      // Allow external pill buttons to control a filter select
      document.querySelectorAll("[data-quick-filter-target='" + tableId + "']").forEach(function (pillBtn) {
        pillBtn.addEventListener("click", function () {
          document.querySelectorAll("[data-quick-filter-target='" + tableId + "']").forEach(function (p) {
            p.classList.remove("active");
          });
          pillBtn.classList.add("active");
          const attr = pillBtn.getAttribute("data-quick-attr");
          const val = pillBtn.getAttribute("data-quick-val");
          selects.forEach(function (sel) {
            if (sel.getAttribute("data-filter-attr") === attr) {
              sel.value = val;
            } else {
              sel.value = "all";
            }
          });
          applyFilters();
        });
      });

      applyFilters();
    });
  }

  function initQuickSampleButtons() {
    document.querySelectorAll("[data-fill-target]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const target = document.getElementById(btn.getAttribute("data-fill-target"));
        const val = btn.getAttribute("data-fill-value");
        if (target && val !== null) {
          target.value = val;
          target.focus();
        }
      });
    });
  }

  function pollHealth() {
    fetch("/api/status")
      .then(function (r) { return r.json(); })
      .then(function (data) {
        const splunkDot = document.getElementById("topbar-splunk-dot");
        const splunkTxt = document.getElementById("topbar-splunk-text");
        const llmDot = document.getElementById("topbar-llm-dot");
        const llmTxt = document.getElementById("topbar-llm-text");

        if (data && data.components) {
          if (splunkDot && splunkTxt) {
            const ok = data.components.splunk === "ok";
            splunkDot.className = "status-dot " + (ok ? "ok" : "err");
            splunkTxt.textContent = ok ? "Splunk Connected" : "Splunk Degraded";
          }
          if (llmDot && llmTxt && data.components.llm) {
            const st = data.components.llm.status;
            const ok = st === "ok";
            llmDot.className = "status-dot " + (ok ? "ok" : "warn");
            llmTxt.textContent = (data.components.llm.model || "LLM") + " (" + st + ")";
          }
        }
      })
      .catch(function () {});
  }

  function setStepState(stepIdx, state) {
    for (let i = 1; i <= 3; i++) {
      const el = document.getElementById("pipeline-step-" + i);
      if (!el) continue;
      el.classList.remove("active", "done");
      if (i < stepIdx) el.classList.add("done");
      else if (i === stepIdx) el.classList.add(state || "active");
    }
  }

  function runDailyPipeline() {
    const btn = document.getElementById("btn-run-pipeline");
    const statusEl = document.getElementById("pipeline-status-text");
    if (!btn) return;
    btn.disabled = true;
    const orig = btn.innerHTML;
    btn.textContent = "Executing Pipeline...";
    setStepState(1, "active");
    if (statusEl) statusEl.textContent = "Step 1/3: Generating & ingesting daily security telemetry into Splunk...";

    fetch("/api/testdata/generate", { method: "POST" })
      .then(function (r) { return r.json(); })
      .then(function (genRes) {
        if (genRes.error) throw new Error(genRes.error);
        setStepState(2, "active");
        if (statusEl) {
          statusEl.textContent = "Step 2/3: Ingested " + (genRes.total_events || 0) + " events. Running DLP exfiltration rules...";
        }
        return fetch("/api/dlp/scan", { method: "POST" });
      })
      .then(function (r) { return r.json(); })
      .then(function (scanRes) {
        if (scanRes.error) throw new Error(scanRes.error);
        setStepState(3, "done");
        const emitted = scanRes.alerts_emitted || 0;
        if (statusEl) {
          statusEl.textContent = "Completed: " + (scanRes.rules_evaluated || 0) + " rules evaluated, " + emitted + " alerts queued for Multi-Agent AI Triage.";
        }
        toast("success", "Daily Exfiltration Pipeline Completed", emitted + " alerts emitted and queued for AI triage.");
        btn.disabled = false;
        btn.innerHTML = orig;
      })
      .catch(function (err) {
        if (statusEl) statusEl.textContent = "Pipeline error: " + err.message;
        toast("error", "Pipeline Failed", err.message);
        btn.disabled = false;
        btn.innerHTML = orig;
      });
  }

  function runQuickDLPScan(btn) {
    if (!btn) return;
    btn.disabled = true;
    const orig = btn.innerHTML;
    btn.textContent = "Scanning...";
    fetch("/api/dlp/scan", { method: "POST" })
      .then(function (r) { return r.json(); })
      .then(function (res) {
        if (res.error) throw new Error(res.error);
        toast("success", "DLP Exfiltration Scan Complete", (res.alerts_emitted || 0) + " alerts emitted across " + (res.rules_evaluated || 0) + " rules.");
        setTimeout(function () {
          if (window.location.pathname === "/tickets") {
            window.location.reload();
          } else {
            btn.disabled = false;
            btn.innerHTML = orig;
          }
        }, 900);
      })
      .catch(function (err) {
        toast("error", "DLP Scan Error", err.message);
        btn.disabled = false;
        btn.innerHTML = orig;
      });
  }

  function syncDACGit(btn) {
    if (!btn) return;
    btn.disabled = true;
    const orig = btn.innerHTML;
    btn.textContent = "Syncing...";
    fetch("/api/dac/git/sync", { method: "POST" })
      .then(function (r) { return r.json(); })
      .then(function (res) {
        if (res.error) throw new Error(res.error);
        const msg = (res.sync && res.sync.message) ? res.sync.message : "Synchronized rules repository.";
        toast("success", "DaC Git Sync Complete", msg);
        setTimeout(function () { window.location.reload(); }, 900);
      })
      .catch(function (err) {
        toast("error", "Git Sync Failed", err.message);
        btn.disabled = false;
        btn.innerHTML = orig;
      });
  }

  function initViewToggles() {
    document.querySelectorAll("[data-view-group]").forEach(function (group) {
      const buttons = group.querySelectorAll("[data-view-toggle]");
      const panels = group.querySelectorAll("[data-view-panel]");
      buttons.forEach(function (btn) {
        btn.addEventListener("click", function () {
          const target = btn.getAttribute("data-view-toggle");
          buttons.forEach(function (b) { b.classList.remove("active"); });
          panels.forEach(function (p) {
            if (p.getAttribute("data-view-panel") === target) {
              p.classList.add("active");
            } else {
              p.classList.remove("active");
            }
          });
          btn.classList.add("active");
        });
      });
    });
  }

  function initHoneycombPosture() {
    const inspector = document.querySelector("[data-hex-inspector]");
    const cells = document.querySelectorAll("[data-hex-cell]");
    const filterBtns = document.querySelectorAll("[data-hex-filter]");
    if (!cells.length) return;

    function updateInspector(cell) {
      if (!inspector) return;
      const matrix = cell.getAttribute("data-hex-matrix") || "";
      const id = cell.getAttribute("data-hex-id") || "";
      const name = cell.getAttribute("data-hex-name") || "";
      const tactic = cell.getAttribute("data-hex-tactic") || "";
      const rules = cell.getAttribute("data-hex-rules") || "";
      const status = cell.getAttribute("data-hex-status") || "";
      const events = cell.getAttribute("data-hex-events") || "0";
      const active = cell.getAttribute("data-hex-active") === "true";

      inspector.textContent = "";
      const domainEl = document.createElement("strong");
      domainEl.textContent = "[" + matrix + "] ";
      const titleEl = document.createElement("span");
      titleEl.textContent = id + " · " + name + " (" + tactic + ") — ";
      const statusEl = document.createElement("strong");
      if (rules) {
        statusEl.textContent = "매핑 규칙: " + rules;
      } else if (status === "blindspot") {
        statusEl.textContent = "사각지대 (24h " + events + "건 유입 · 규칙 없음 — 클릭하여 규칙 생성)";
      } else {
        statusEl.textContent = "미탐지 공백 (클릭하여 AI Rule Maker로 규칙 생성)";
      }
      inspector.appendChild(domainEl);
      inspector.appendChild(titleEl);
      inspector.appendChild(statusEl);
      if (active && rules) {
        const evEl = document.createElement("span");
        evEl.textContent = " · 24h " + events + "건";
        inspector.appendChild(evEl);
      }
    }

    cells.forEach(function (cell) {
      cell.addEventListener("mouseenter", function () { updateInspector(cell); });
      cell.addEventListener("focus", function () { updateInspector(cell); });
    });

    filterBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        const target = btn.getAttribute("data-hex-filter") || "all";
        filterBtns.forEach(function (b) { b.classList.remove("active"); });
        btn.classList.add("active");
        cells.forEach(function (cell) {
          const st = cell.getAttribute("data-hex-status") || "";
          const match = target === "all" || st === target || (target === "candidate" && st === "blindspot");
          cell.classList.toggle("is-dimmed", !match);
        });
      });
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    initTheme();
    initMobileSidebar();
    initTabs();
    initCopyButtons();
    initTableFilters();
    initViewToggles();
    initQuickSampleButtons();
    initHoneycombPosture();
    setInterval(pollHealth, 30000);
  });

  async function runBatchRCA(btn) {
    if (!btn) return;
    const raw = (btn.getAttribute("data-rca-batch-ids") || "").trim();
    const ids = raw ? raw.split(",").map(function (s) { return s.trim(); }).filter(Boolean) : [];
    if (!ids.length) {
      toast("info", "RCA 대상 없음", "모든 티켓에 이미 RCA 분석이 완료되어 있습니다.");
      return;
    }
    btn.disabled = true;
    const orig = btn.innerHTML;
    let ok = 0;
    let fail = 0;
    for (let i = 0; i < ids.length; i++) {
      btn.textContent = "RCA 분석 중 (" + (i + 1) + "/" + ids.length + ")...";
      try {
        const resp = await fetch("/api/tickets/" + encodeURIComponent(ids[i]) + "/rca", { method: "POST" });
        if (!resp.ok) {
          fail++;
        } else {
          ok++;
        }
      } catch (e) {
        fail++;
      }
    }
    toast(fail > 0 ? "warning" : "success", "일괄 RCA 분석 완료", "성공 " + ok + "건" + (fail > 0 ? ", 실패 " + fail + "건" : ""));
    setTimeout(function () { window.location.reload(); }, 800);
    if (ok === 0 && fail > 0) {
      btn.disabled = false;
      btn.innerHTML = orig;
    }
  }

  async function runPrecisionAdvisor(evt, form) {
    if (!form || !window.fetch || !window.ReadableStream) {
      return true;
    }
    if (evt) evt.preventDefault();
    const ticketId = form.getAttribute("data-ticket-id");
    if (!ticketId) {
      form.submit();
      return false;
    }

    const allBtns = Array.from(document.querySelectorAll("[data-fsd-advisor-form] button[type='submit']"));
    const origTexts = allBtns.map(function (b) { return b.textContent; });
    allBtns.forEach(function (b) {
      b.disabled = true;
      b.textContent = "정밀 분석 중...";
    });

    const hud = document.getElementById("fsd-hud");
    const hudBar = document.getElementById("fsd-hud-bar");
    const hudTitle = document.getElementById("fsd-hud-title");
    const hudDot = document.getElementById("fsd-hud-dot");
    const hudTimer = document.getElementById("fsd-hud-timer");
    const logFeed = document.getElementById("fsd-log-feed");
    const stagePills = Array.from(document.querySelectorAll("[data-fsd-stage]"));

    if (hud) hud.style.display = "block";
    if (logFeed) logFeed.textContent = "";
    if (hudBar) hudBar.style.width = "8%";
    if (hudDot) hudDot.className = "status-dot warn";
    stagePills.forEach(function (p) { p.classList.remove("active", "done"); });

    const startedAt = Date.now();
    const timerHandle = setInterval(function () {
      if (hudTimer) {
        hudTimer.textContent = ((Date.now() - startedAt) / 1000).toFixed(1) + "s";
      }
    }, 200);

    function appendLog(ev) {
      if (!logFeed || !ev) return;
      const line = document.createElement("div");
      line.className = "fsd-log-line";
      const badge = document.createElement("span");
      badge.className = "mono";
      badge.style.fontWeight = "700";
      badge.textContent = "[" + (ev.stage || "?") + "/" + (ev.total_stages || 6) + "] ";
      const txt = document.createElement("span");
      txt.textContent = (ev.title || "") + (ev.detail ? " — " + ev.detail : "");
      line.appendChild(badge);
      line.appendChild(txt);
      logFeed.appendChild(line);
      logFeed.scrollTop = logFeed.scrollHeight;
    }

    function updateStageUI(ev) {
      if (!ev) return;
      const st = Number(ev.stage) || 1;
      const tot = Number(ev.total_stages) || 6;
      const pct = ev.status === "done" ? 100 : Math.min(95, Math.max(10, Math.round((st / tot) * 90)));
      if (hudBar) hudBar.style.width = pct + "%";
      if (hudTitle && ev.title) hudTitle.textContent = ev.title;
      stagePills.forEach(function (p) {
        const ps = Number(p.getAttribute("data-fsd-stage"));
        p.classList.remove("active", "done");
        if (ps < st || (ps === st && ev.status === "done")) {
          p.classList.add("done");
        } else if (ps === st) {
          p.classList.add("active");
        }
      });
      appendLog(ev);
    }

    try {
      const resp = await fetch("/api/tickets/" + encodeURIComponent(ticketId) + "/recommend-actions/stream", {
        method: "POST",
        headers: { "Accept": "text/event-stream" }
      });
      if (!resp.ok || !resp.body) {
        throw new Error("HTTP " + resp.status);
      }

      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let streamError = null;
      let finished = false;

      while (true) {
        const chunk = await reader.read();
        if (chunk.done) break;
        buffer += decoder.decode(chunk.value, { stream: true });

        let idx;
        while ((idx = buffer.indexOf("\n\n")) !== -1) {
          const frame = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 2);
          let eventName = "message";
          const dataLines = [];
          frame.split(/\r?\n/).forEach(function (rawLine) {
            if (rawLine.startsWith("event:")) {
              eventName = rawLine.slice(6).trim();
            } else if (rawLine.startsWith("data:")) {
              dataLines.push(rawLine.slice(5).trim());
            }
          });
          if (!dataLines.length) continue;
          let payload = null;
          try {
            payload = JSON.parse(dataLines.join("\n"));
          } catch (e) {
            continue;
          }
          if (eventName === "progress") {
            updateStageUI(payload);
          } else if (eventName === "error") {
            streamError = (payload && payload.error) ? payload.error : "Precision advisor stream error";
          } else if (eventName === "done") {
            finished = true;
            if (hudDot) hudDot.className = "status-dot ok";
            if (hudBar) hudBar.style.width = "100%";
            toast("success", "정밀 실행 조치 분석 완료", "새로운 증거 " + (payload.evidence_added || 0) + "건 반영 · 화면을 갱신합니다.");
            setTimeout(function () { window.location.reload(); }, 650);
          }
        }
      }

      if (streamError) {
        throw new Error(streamError);
      }
      if (!finished) {
        window.location.reload();
      }
    } catch (err) {
      if (hudDot) hudDot.className = "status-dot err";
      toast("error", "정밀 실행 조치 분석 오류", err.message || String(err));
      allBtns.forEach(function (b, i) {
        b.disabled = false;
        b.textContent = origTexts[i] || "정밀 재분석";
      });
    } finally {
      clearInterval(timerHandle);
    }
    return false;
  }

  function selectRecommendedAction(btn) {
    if (!btn) return;
    const action = btn.getAttribute("data-rec-action") || "";
    const label = btn.getAttribute("data-rec-label") || action;
    const target = btn.getAttribute("data-rec-target") || "";
    const note = btn.getAttribute("data-rec-note") || "";
    const sel = document.getElementById("action-select");
    if (sel && action) {
      sel.value = action;
      sel.focus();
    }
    const targetEl = document.getElementById("action-target");
    if (targetEl && target) {
      targetEl.value = target;
    }
    const notesEl = document.getElementById("analyst-notes");
    if (notesEl && note) {
      if (!notesEl.value.trim() || notesEl.getAttribute("data-autofilled") === "true") {
        notesEl.value = note;
        notesEl.setAttribute("data-autofilled", "true");
      }
    }
    toast("info", "추천 조치 선택됨", label + (target ? " (대상: " + target + ")" : "") + " — 검토 후 '조치 승인 및 티켓 종결'을 눌러 확정하세요.");
  }

  window.Logccino = {
    toast: toast,
    runDailyPipeline: runDailyPipeline,
    runQuickDLPScan: runQuickDLPScan,
    runBatchRCA: runBatchRCA,
    runPrecisionAdvisor: runPrecisionAdvisor,
    selectRecommendedAction: selectRecommendedAction,
    syncDACGit: syncDACGit
  };
})();
