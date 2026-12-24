(() => {
  "use strict";

  const invoke = window.__TAURI__?.core?.invoke;

  const els = {
    tabDecrypt: document.getElementById("tab-decrypt"),
    tabExport: document.getElementById("tab-export"),
    viewDecrypt: document.getElementById("view-decrypt"),
    viewExport: document.getElementById("view-export"),
    footerVerifyWrap: document.getElementById("footer-verify-wrap"),
    footerSplitWrap: document.getElementById("footer-split-wrap"),

    envAccount: document.getElementById("env-account"),
    envAccountSelect: document.getElementById("env-account-select"),
    envFingerprint: document.getElementById("env-fingerprint"),
    envWal: document.getElementById("env-wal"),
    envWarning: document.getElementById("env-warning"),
    sourceMeta: document.getElementById("source-meta"),
    inputPath: document.getElementById("input-path"),
    outputPath: document.getElementById("output-path"),
    overrideKey: document.getElementById("override-key"),
    overrideConfig: document.getElementById("override-config"),
    overrideMachineId: document.getElementById("override-machine-id"),
    chkVerify: document.getElementById("chk-verify"),
    btnRescan: document.getElementById("btn-rescan"),
    btnBrowseInput: document.getElementById("btn-browse-input"),
    btnBrowseOutput: document.getElementById("btn-browse-output"),
    btnBrowseConfig: document.getElementById("btn-browse-config"),
    btnDecrypt: document.getElementById("btn-decrypt"),
    btnOpenFolder: document.getElementById("btn-open-folder"),
    btnCopyPath: document.getElementById("btn-copy-path"),
    btnCopyLabel: document.getElementById("btn-copy-label"),
    btnGotoExport: document.getElementById("btn-goto-export"),
    resultIdle: document.getElementById("result-idle"),
    resultRunning: document.getElementById("result-running"),
    resultError: document.getElementById("result-error"),
    resultErrorMsg: document.getElementById("result-error-msg"),
    resultSuccess: document.getElementById("result-success"),
    resTiming: document.getElementById("res-timing"),
    resPages: document.getElementById("res-pages"),
    resSize: document.getElementById("res-size"),
    resIntegrity: document.getElementById("res-integrity"),
    resTablesRow: document.getElementById("res-tables-row"),
    resTables: document.getElementById("res-tables"),

    exportDbPath: document.getElementById("export-db-path"),
    exportOutDir: document.getElementById("export-out-dir"),
    btnBrowseExportDb: document.getElementById("btn-browse-export-db"),
    btnBrowseExportDir: document.getElementById("btn-browse-export-dir"),
    fmtJson: document.getElementById("fmt-json"),
    fmtCsv: document.getElementById("fmt-csv"),
    fmtHtml: document.getElementById("fmt-html"),
    fmtXlsx: document.getElementById("fmt-xlsx"),
    chkIncludeMedia: document.getElementById("chk-include-media"),
    chkSplit: document.getElementById("chk-split"),
    btnExport: document.getElementById("btn-export"),
    btnOpenExportFolder: document.getElementById("btn-open-export-folder"),
    exportIdle: document.getElementById("export-idle"),
    exportRunning: document.getElementById("export-running"),
    exportError: document.getElementById("export-error"),
    exportErrorMsg: document.getElementById("export-error-msg"),
    exportSuccess: document.getElementById("export-success"),
    expEvents: document.getElementById("exp-events"),
    expChats: document.getElementById("exp-chats"),
    expFormats: document.getElementById("exp-formats"),
    expMediaRow: document.getElementById("exp-media-row"),
    expMedia: document.getElementById("exp-media"),
    expTiming: document.getElementById("exp-timing"),
  };

  let lastOutputPath = "";
  let lastExportDir = "";
  let isBusy = false;
  let detectedAccounts = [];
  let selectedAccountId = null;

  function formatBytes(bytes) {
    if (bytes == null) return "--";
    if (bytes >= 1024 * 1024) {
      return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
    }
    if (bytes >= 1024) {
      return `${(bytes / 1024).toFixed(1)} KiB`;
    }
    return `${bytes} B`;
  }

  function setMode(mode) {
    const isDecrypt = mode === "decrypt";
    els.tabDecrypt.classList.toggle("active", isDecrypt);
    els.tabDecrypt.setAttribute("aria-selected", String(isDecrypt));
    els.tabExport.classList.toggle("active", !isDecrypt);
    els.tabExport.setAttribute("aria-selected", String(!isDecrypt));

    els.viewDecrypt.classList.toggle("hidden", !isDecrypt);
    els.viewExport.classList.toggle("hidden", isDecrypt);
    els.footerVerifyWrap.classList.toggle("hidden", !isDecrypt);
    els.footerSplitWrap.classList.toggle("hidden", isDecrypt);
    els.btnDecrypt.classList.toggle("hidden", !isDecrypt);
    els.btnExport.classList.toggle("hidden", isDecrypt);
  }

  function setResultView(state) {
    els.resultIdle.classList.toggle("hidden", state !== "idle");
    els.resultRunning.classList.toggle("hidden", state !== "running");
    els.resultError.classList.toggle("hidden", state !== "error");
    els.resultSuccess.classList.toggle("hidden", state !== "success");
  }

  function setExportView(state) {
    els.exportIdle.classList.toggle("hidden", state !== "idle");
    els.exportRunning.classList.toggle("hidden", state !== "running");
    els.exportError.classList.toggle("hidden", state !== "error");
    els.exportSuccess.classList.toggle("hidden", state !== "success");
  }

  function setBusy(busy, action = "decrypt") {
    isBusy = busy;
    els.btnDecrypt.disabled = busy;
    els.btnExport.disabled = busy;
    els.btnRescan.disabled = busy;
    els.btnBrowseInput.disabled = busy;
    els.btnBrowseOutput.disabled = busy;
    els.btnBrowseExportDb.disabled = busy;
    els.btnBrowseExportDir.disabled = busy;
    els.btnDecrypt.textContent = busy && action === "decrypt" ? "Decrypting..." : "Decrypt";
    els.btnExport.textContent = busy && action === "export" ? "Exporting..." : "Export";
  }

  function updateSourceMetaDisplay(info) {
    if (!info) {
      els.sourceMeta.textContent = "";
      return;
    }
    if (!info.exists) {
      els.sourceMeta.textContent = "not found";
      els.sourceMeta.className = "field-meta mono status-err";
      return;
    }
    const parts = [formatBytes(info.dbSizeBytes)];
    if (info.walPresent) {
      parts.push(`+WAL ${formatBytes(info.walSizeBytes)}`);
    }
    els.sourceMeta.textContent = parts.join(" · ");
    els.sourceMeta.className = "field-meta mono";
  }

  async function inspectCurrentInputPath() {
    if (!invoke) return;
    const p = els.inputPath.value.trim();
    if (!p) {
      updateSourceMetaDisplay(null);
      return;
    }
    try {
      const info = await invoke("inspect_source_path", { path: p });
      updateSourceMetaDisplay(info);
    } catch {
      updateSourceMetaDisplay(null);
    }
  }

  function applySelectedAccount(acct, updatePaths = true) {
    if (!acct) return;
    selectedAccountId = acct.id;

    if (acct.keyFingerprint) {
      const tag = acct.fingerprintVerified ? "verified" : "unverified";
      els.envFingerprint.textContent = `${acct.keyFingerprint} [${tag}]`;
      els.envFingerprint.className = acct.fingerprintVerified
        ? "env-value mono status-ok"
        : "env-value mono status-warn";
    } else {
      els.envFingerprint.textContent = "unavailable";
      els.envFingerprint.className = "env-value mono status-warn";
    }

    if (acct.walPresent) {
      els.envWal.textContent = `present (${formatBytes(acct.walSizeBytes)})`;
      els.envWal.className = "env-value mono status-ok";
    } else if (acct.dbExists) {
      els.envWal.textContent = "none";
      els.envWal.className = "env-value mono muted";
    } else {
      els.envWal.textContent = "--";
      els.envWal.className = "env-value mono";
    }

    if (updatePaths && acct.dbPath) {
      els.inputPath.value = acct.dbPath;
      els.exportDbPath.value = acct.dbPath;
      updateSourceMetaDisplay({
        exists: acct.dbExists,
        dbSizeBytes: acct.dbSizeBytes,
        walPresent: acct.walPresent,
        walSizeBytes: acct.walSizeBytes,
      });
    }
  }

  async function detectEnvironment(preserveUserPaths = false) {
    if (!invoke) return;
    els.envAccount.textContent = "Scanning...";
    els.envAccount.className = "env-value mono";
    els.envAccount.classList.remove("hidden");
    els.envAccountSelect.classList.add("hidden");
    els.envAccountSelect.innerHTML = "";
    detectedAccounts = [];
    selectedAccountId = null;
    els.envFingerprint.textContent = "--";
    els.envFingerprint.className = "env-value mono";
    els.envWal.textContent = "--";
    els.envWal.className = "env-value mono";
    els.envWarning.classList.add("hidden");

    const configOverride = els.overrideConfig.value.trim() || null;
    const machineIdOverride = els.overrideMachineId.value.trim() || null;

    try {
      const res = await invoke("detect_viber_environment", {
        configOverride,
        machineIdOverride,
      });

      detectedAccounts = Array.isArray(res.accounts) ? res.accounts : [];

      if (detectedAccounts.length > 1) {
        els.envAccount.classList.add("hidden");
        els.envAccountSelect.classList.remove("hidden");
        for (const acct of detectedAccounts) {
          const opt = document.createElement("option");
          opt.value = acct.id;
          opt.textContent = acct.id;
          els.envAccountSelect.appendChild(opt);
        }
        selectedAccountId = detectedAccounts[0].id;
        els.envAccountSelect.value = selectedAccountId;
      } else if (res.accountId) {
        selectedAccountId = res.accountId;
        els.envAccount.textContent = res.accountId;
      } else {
        els.envAccount.textContent = "Not detected";
        els.envAccount.className = "env-value mono status-warn";
      }

      if (res.keyFingerprint) {
        const tag = res.fingerprintVerified ? "verified" : "unverified";
        els.envFingerprint.textContent = `${res.keyFingerprint} [${tag}]`;
        els.envFingerprint.className = res.fingerprintVerified
          ? "env-value mono status-ok"
          : "env-value mono status-warn";
      } else {
        els.envFingerprint.textContent = "unavailable";
        els.envFingerprint.className = "env-value mono status-warn";
      }

      if (res.walPresent) {
        els.envWal.textContent = `present (${formatBytes(res.walSizeBytes)})`;
        els.envWal.className = "env-value mono status-ok";
      } else if (res.found) {
        els.envWal.textContent = "none";
        els.envWal.className = "env-value mono muted";
      } else {
        els.envWal.textContent = "--";
      }

      if (res.warning) {
        els.envWarning.textContent = res.warning;
        els.envWarning.classList.remove("hidden");
      }

      if (!preserveUserPaths || !els.inputPath.value.trim()) {
        if (res.dbPath) {
          els.inputPath.value = res.dbPath;
        }
      }
      if (!preserveUserPaths || !els.outputPath.value.trim()) {
        if (res.defaultOutputPath) {
          els.outputPath.value = res.defaultOutputPath;
        }
      }
      if (!els.exportDbPath.value.trim() && res.dbPath) {
        els.exportDbPath.value = res.dbPath;
      }
      if (!els.exportOutDir.value.trim()) {
        try {
          const defDir = await invoke("default_export_dir");
          if (defDir) els.exportOutDir.value = defDir;
        } catch {
          // ignore
        }
      }

      updateSourceMetaDisplay(
        res.dbPath && els.inputPath.value.trim() === res.dbPath
          ? {
              exists: res.found,
              dbSizeBytes: res.dbSizeBytes,
              walPresent: res.walPresent,
              walSizeBytes: res.walSizeBytes,
            }
          : null
      );
      if (els.inputPath.value.trim() && els.inputPath.value.trim() !== res.dbPath) {
        await inspectCurrentInputPath();
      }
    } catch (err) {
      els.envAccount.textContent = "Error";
      els.envAccount.className = "env-value mono status-err";
      els.envWarning.textContent = String(err);
      els.envWarning.classList.remove("hidden");
    }
  }

  async function runDecrypt() {
    if (!invoke || isBusy) return;

    const outputPath = els.outputPath.value.trim();
    if (!outputPath) {
      els.resultErrorMsg.textContent = "Please specify an output file path.";
      setResultView("error");
      return;
    }

    setBusy(true, "decrypt");
    setResultView("running");

    const request = {
      inputPath: els.inputPath.value.trim() || null,
      outputPath,
      verify: els.chkVerify.checked,
      hexkeyOverride: els.overrideKey.value.trim() || null,
      configDbOverride: els.overrideConfig.value.trim() || null,
      machineIdOverride: els.overrideMachineId.value.trim() || null,
      accountId: selectedAccountId,
    };

    try {
      const res = await invoke("run_decrypt", { request });
      lastOutputPath = res.outputPath;
      els.exportDbPath.value = res.outputPath;

      els.resTiming.textContent = `key ${res.keyDerivationUs} us · decrypt ${res.decryptMs.toFixed(2)} ms`;
      els.resPages.textContent = `${res.totalPages} pages (${res.pageSize} B) · ${res.walFramesReplayed} WAL frames replayed`;
      els.resSize.textContent = `${formatBytes(res.outputBytes)} (${res.outputBytes.toLocaleString()} B)`;

      if (res.integrityVerified) {
        els.resIntegrity.textContent = `PRAGMA integrity_check = ${res.integrityStatus}`;
        els.resIntegrity.className = "kv-val mono status-ok";
      } else {
        els.resIntegrity.textContent = "skipped";
        els.resIntegrity.className = "kv-val mono muted";
      }

      if (res.tableCounts) {
        const parts = [];
        if (res.tableCounts.chatInfo != null) parts.push(`ChatInfo ${res.tableCounts.chatInfo}`);
        if (res.tableCounts.contact != null) parts.push(`Contact ${res.tableCounts.contact}`);
        if (res.tableCounts.events != null) parts.push(`Events ${res.tableCounts.events}`);
        if (parts.length > 0) {
          els.resTables.textContent = parts.join(" · ");
          els.resTablesRow.classList.remove("hidden");
        } else {
          els.resTablesRow.classList.add("hidden");
        }
      } else {
        els.resTablesRow.classList.add("hidden");
      }

      els.btnCopyLabel.textContent = "Copy Path";
      setResultView("success");
    } catch (err) {
      els.resultErrorMsg.textContent = String(err);
      setResultView("error");
    } finally {
      setBusy(false, "decrypt");
    }
  }

  async function runExport() {
    if (!invoke || isBusy) return;

    const outDir = els.exportOutDir.value.trim();
    if (!outDir) {
      els.exportErrorMsg.textContent = "Please specify an export output folder.";
      setExportView("error");
      return;
    }

    const formats = [];
    if (els.fmtJson.checked) formats.push("json");
    if (els.fmtCsv.checked) formats.push("csv");
    if (els.fmtHtml.checked) formats.push("html");
    if (els.fmtXlsx.checked) formats.push("xlsx");

    if (formats.length === 0) {
      els.exportErrorMsg.textContent = "Select at least one export format.";
      setExportView("error");
      return;
    }

    setBusy(true, "export");
    setExportView("running");

    const request = {
      dbPath: els.exportDbPath.value.trim() || null,
      outDir,
      formats,
      split: els.chkSplit.checked,
      includeMedia: els.chkIncludeMedia.checked,
      hexkeyOverride: els.overrideKey.value.trim() || null,
      configDbOverride: els.overrideConfig.value.trim() || null,
      machineIdOverride: els.overrideMachineId.value.trim() || null,
      accountId: selectedAccountId,
    };

    try {
      const res = await invoke("run_export", { request });
      lastExportDir = res.outDir;

      els.expEvents.textContent = `${res.exportedEvents} / ${res.totalDbEvents} exported · ${res.skippedEvents} skipped · ${res.orphanEventCount} orphan`;
      els.expChats.textContent = `${res.chatCount} conversations · ${res.filesWritten} files written`;
      els.expFormats.textContent = res.formats.join(", ");
      if (res.includeMedia) {
        els.expMedia.textContent = `${res.mediaFullCopied} full · ${res.mediaThumbOnly} thumb · ${res.mediaMissing} missing`;
        els.expMediaRow.classList.remove("hidden");
      } else {
        els.expMediaRow.classList.add("hidden");
      }
      const timingParts = [];
      if (res.autoDecrypted && res.decryptMs != null) {
        timingParts.push(`decrypt ${res.decryptMs.toFixed(2)} ms`);
      }
      timingParts.push(`export ${res.elapsedMs.toFixed(2)} ms`);
      els.expTiming.textContent = timingParts.join(" · ");

      setExportView("success");
    } catch (err) {
      els.exportErrorMsg.textContent = String(err);
      setExportView("error");
    } finally {
      setBusy(false, "export");
    }
  }

  // Tab switching
  els.tabDecrypt.addEventListener("click", () => setMode("decrypt"));
  els.tabExport.addEventListener("click", () => setMode("export"));
  els.btnGotoExport.addEventListener("click", () => {
    if (lastOutputPath) {
      els.exportDbPath.value = lastOutputPath;
    }
    setMode("export");
  });

  // Actions
  els.envAccountSelect.addEventListener("change", () => {
    const id = els.envAccountSelect.value;
    const acct = detectedAccounts.find((a) => a.id === id);
    if (acct) {
      applySelectedAccount(acct, true);
    }
  });
  els.btnRescan.addEventListener("click", () => detectEnvironment(false));
  els.btnDecrypt.addEventListener("click", runDecrypt);
  els.btnExport.addEventListener("click", runExport);

  els.inputPath.addEventListener("blur", inspectCurrentInputPath);
  els.inputPath.addEventListener("keydown", (e) => {
    if (e.key === "Enter") inspectCurrentInputPath();
  });

  els.btnBrowseInput.addEventListener("click", async () => {
    if (!invoke || isBusy) return;
    try {
      const picked = await invoke("pick_input_file", {
        defaultDir: els.inputPath.value.trim() || null,
      });
      if (picked) {
        els.inputPath.value = picked;
        await inspectCurrentInputPath();
      }
    } catch (err) {
      els.resultErrorMsg.textContent = String(err);
      setResultView("error");
    }
  });

  els.btnBrowseOutput.addEventListener("click", async () => {
    if (!invoke || isBusy) return;
    try {
      const picked = await invoke("pick_output_file", {
        defaultPath: els.outputPath.value.trim() || null,
      });
      if (picked) {
        els.outputPath.value = picked;
      }
    } catch (err) {
      els.resultErrorMsg.textContent = String(err);
      setResultView("error");
    }
  });

  els.btnBrowseConfig.addEventListener("click", async () => {
    if (!invoke || isBusy) return;
    try {
      const picked = await invoke("pick_config_file", {
        defaultPath: els.overrideConfig.value.trim() || null,
      });
      if (picked) {
        els.overrideConfig.value = picked;
        await detectEnvironment(true);
      }
    } catch (err) {
      els.resultErrorMsg.textContent = String(err);
      setResultView("error");
    }
  });

  els.btnBrowseExportDb.addEventListener("click", async () => {
    if (!invoke || isBusy) return;
    try {
      const picked = await invoke("pick_input_file", {
        defaultDir: els.exportDbPath.value.trim() || null,
      });
      if (picked) {
        els.exportDbPath.value = picked;
      }
    } catch (err) {
      els.exportErrorMsg.textContent = String(err);
      setExportView("error");
    }
  });

  els.btnBrowseExportDir.addEventListener("click", async () => {
    if (!invoke || isBusy) return;
    try {
      const picked = await invoke("pick_export_dir", {
        defaultDir: els.exportOutDir.value.trim() || null,
      });
      if (picked) {
        els.exportOutDir.value = picked;
      }
    } catch (err) {
      els.exportErrorMsg.textContent = String(err);
      setExportView("error");
    }
  });

  els.btnOpenFolder.addEventListener("click", async () => {
    if (!invoke || !lastOutputPath) return;
    try {
      await invoke("open_output_folder", { path: lastOutputPath });
    } catch (err) {
      els.resultErrorMsg.textContent = String(err);
      setResultView("error");
    }
  });

  els.btnOpenExportFolder.addEventListener("click", async () => {
    if (!invoke || !lastExportDir) return;
    try {
      await invoke("open_output_folder", { path: lastExportDir });
    } catch (err) {
      els.exportErrorMsg.textContent = String(err);
      setExportView("error");
    }
  });

  els.btnCopyPath.addEventListener("click", async () => {
    if (!lastOutputPath) return;
    try {
      await navigator.clipboard.writeText(lastOutputPath);
      els.btnCopyLabel.textContent = "Copied";
      setTimeout(() => {
        els.btnCopyLabel.textContent = "Copy Path";
      }, 1500);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = lastOutputPath;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      els.btnCopyLabel.textContent = "Copied";
      setTimeout(() => {
        els.btnCopyLabel.textContent = "Copy Path";
      }, 1500);
    }
  });

  // Auto-detect on launch
  detectEnvironment(false);
})();
