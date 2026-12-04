"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  const storageKey = `ampc-session:${location.origin}`;
  let initialToken = new URLSearchParams(location.hash.slice(1)).get("token");
  let cachedToken = "",
    storageAvailable = false;
  try {
    if (initialToken) sessionStorage.setItem(storageKey, initialToken);
    else cachedToken = sessionStorage.getItem(storageKey) || "";
    storageAvailable = true;
  } catch (_) {
    // Some privacy settings block storage. The fragment keeps reload usable.
  }
  let token = initialToken || cachedToken;
  if (initialToken && storageAvailable) {
    history.replaceState(null, "", location.pathname);
  }
  initialToken = "";
  cachedToken = "";
  $("session-storage-note").hidden = storageAvailable || !token;
  let config = null,
    file = null,
    operation = "encrypt",
    job = null,
    pollTimer = null;
  let uploading = false,
    downloading = false,
    clearing = false,
    uploadController = null,
    closed = false;
  let clearedJobId = null, lostPolls = 0;
  let recoveryId = "", keyRequest = null;
  const sessionEvents = token && typeof BroadcastChannel === "function"
    ? new BroadcastChannel(`${storageKey}:${token}`) : null;
  const downloadUrls = new Set();
  const busyStates = new Set(["receiving", "queued", "running", "cancelling"]);
  const labels = {
    encrypt: "Cifrar archivo",
    decrypt: "Descifrar archivo",
    verify: "Verificar archivo",
  };
  const bytes = (value) => {
    const size = Number(value) || 0;
    if (size < 1024) return `${size} bytes`;
    if (size < 1048576)
      return `${(size / 1024).toLocaleString("es", { maximumFractionDigits: 1 })} KiB`;
    return `${(size / 1048576).toLocaleString("es", { maximumFractionDigits: 1 })} MiB`;
  };
  let selectedMagic = "";
  const duration = (seconds) => {
    const n = Math.max(0, Math.round(seconds));
    return n >= 3600 ? `${Math.floor(n/3600)} h ${Math.floor(n%3600/60)} min` : n >= 60 ? `${Math.floor(n/60)} min ${n%60} s` : `${n} s`;
  };
  function updateFileHints() {
    $("format-hint").hidden = !file;
    $("output-hint").hidden = !file || operation === "verify";
    if (!file) return;
    const recognized = selectedMagic === "AMPCPRO6";
    $("format-hint").textContent = recognized ? "Formato detectado: AMPCPRO6. Tu clave de recuperación permite verificar la autenticidad." : (operation === "encrypt" ? "El contenido original se conservará." : "El programa comprobará el formato al iniciar.");
    const name = file.name, base = name.toLowerCase().endsWith(".ampc") && name.length > 5 ? name.slice(0,-5) : name;
    $("output-hint").textContent = `Nombre de descarga previsto: ${operation === "encrypt" ? name+".ampc" : base === name ? name+".recuperado" : base}. El navegador decide la carpeta de descarga.`;
  }
  const isBusy = () => uploading || (job && busyStates.has(job.status));
  const message = (text) => {
    $("alert").textContent = text || "";
    $("alert").hidden = !text;
  };
  const hideMessage = () => message("");
  const encodeOptions = (value) => {
    const data = new TextEncoder().encode(JSON.stringify(value));
    let binary = "";
    for (const byte of data) binary += String.fromCharCode(byte);
    return btoa(binary);
  };
  async function request(path, options = {}) {
    let response;
    try {
      response = await fetch(path, {
        cache: "no-store",
        credentials: "omit",
        ...options,
        headers: { "X-AMPC-Token": token, ...(options.headers || {}) },
      });
    } catch (error) {
      if (error.name === "AbortError") throw error;
      // The browser explains this in its own language and without any detail.
      const lost = new Error("AMPC Studio no responde. Comprueba que la aplicación sigue abierta.");
      lost.name = "ConnectionError";
      throw lost;
    }
    if (!response.ok) {
      let error =
        "No se pudo completar la solicitud. Comprueba que la aplicación sigue abierta.";
      try {
        error = (await response.json()).error || error;
      } catch (_) {
        /* fixed public fallback */
      }
      throw new Error(error);
    }
    return response;
  }
  async function json(path, options = {}) {
    return (await request(path, options)).json();
  }
  function limit() {
    if (!config) return 0;
    return operation === "encrypt"
      ? config.max_encrypt_bytes
      : config.max_upload_bytes;
  }
  function updateLimits() {
    $("upload-limit").textContent = config
      ? `Hasta ${bytes(limit())} · espacio de trabajo de ${bytes(config.max_workspace_bytes)}`
      : "Consultando límites de la sesión…";
    updateFileHints();
    if (file && file.size > limit())
      message(
        `El archivo supera el máximo de ${bytes(limit())} para esta configuración.`,
      );
    updateSubmit();
  }
  function updateSubmit() {
    const password = $("password").value;
    const creating = operation === "encrypt";
    let issue = "";
    if (!creating && new TextEncoder().encode(password).length > 1024)
      issue = "La clave de recuperación supera el máximo de 1024 bytes UTF-8.";
    else if (
      creating && $("confirm-password").value && password !== $("confirm-password").value
    )
      issue = "La clave de confirmación no coincide.";
    $("input-feedback").textContent = issue;
    $("input-feedback").hidden = !issue;
    const unavailable = !config || !file || !!isBusy() || downloading || clearing || closed;
    const valid = creating
      ? recoveryId && password && password === $("confirm-password").value
      : password && !issue;
    $("submit").disabled = unavailable || !valid || file.size > limit();
    $("generate-password").disabled = unavailable || !!keyRequest;
  }
  function maskSecrets() {
    $("password").type = "password";
    $("show-password").setAttribute("aria-pressed", "false");
    $("show-password").setAttribute("aria-label", "Mostrar clave de recuperación");
  }
  function selectOperation(next, focus = false) {
    if (isBusy() || closed) return;
    if (operation !== next) clearCredentials();
    maskSecrets();
    operation = next;
    document.querySelectorAll(".tab").forEach((tab) => {
      const selected = tab.dataset.operation === next;
      tab.setAttribute("aria-selected", String(selected));
      tab.tabIndex = selected ? 0 : -1;
      if (selected && focus) tab.focus();
    });
    $("operation-panel").setAttribute("aria-labelledby", `tab-${next}`);
    const encrypt = next === "encrypt";
    $("academic-trace-field").hidden = next === "verify";
    $("academic-trace").checked = false;
    $("confirmation-field").hidden = !encrypt;
    $("password-tools").hidden = !encrypt;
    $("choose-text").hidden = !encrypt;
    $("confirm-password").value = "";
    $("password-label").textContent = "Clave de recuperación";
    $("password").readOnly = encrypt;
    document
      .querySelector(".password-grid")
      .classList.toggle("single", !encrypt);
    $("password").placeholder = encrypt
      ? "Genera la clave de este archivo"
      : "Clave del archivo";
    $("password").autocomplete = encrypt ? "off" : "current-password";
    $("submit-label").textContent = labels[next];
    $("submit")
      .querySelector("use")
      .setAttribute(
        "href",
        next === "encrypt"
          ? "#i-lock"
          : next === "decrypt"
            ? "#i-open"
            : "#i-shield",
      );
    $("file-heading").textContent = encrypt
      ? "Elige el archivo que quieres proteger"
      : next === "decrypt"
        ? "Elige el archivo que quieres recuperar"
        : "Elige el archivo que quieres verificar";
    $("file-description").textContent = encrypt
      ? "Cualquier formato. Su contenido se mantiene intacto."
      : "Selecciona un contenedor AMPC. Tu archivo original se conserva.";
    $("settings-heading").textContent = encrypt ? "Genera la clave de recuperación" : "Introduce la credencial del archivo";
    $("settings-description").textContent = encrypt
      ? "AMPC genera 256 bits aleatorios para este archivo."
      : next === "decrypt"
        ? "El formato y sus parámetros se detectan automáticamente."
        : "Se comprueba todo el contenido sin guardar un archivo de texto claro.";
    $("password-help").textContent = encrypt
      ? "Guarda la clave por separado y pégala en el campo de confirmación. La necesitarás para recuperar el archivo."
      : "Introduce los 64 caracteres hexadecimales de la clave de recuperación.";
    hideMessage();
    updateLimits();
  }
  function clearCredentials() {
    keyRequest?.abort();
    keyRequest = null;
    recoveryId = "";
    maskSecrets();
    $("password").value = "";
    $("confirm-password").value = "";
  }
  function discardSelection() {
    file = null;
    selectedMagic = "";
    updateFileHints();
    $("file-input").value = "";
    $("file-name").textContent = "";
    $("file-size").textContent = "";
    $("format-hint").textContent = "";
    $("output-hint").textContent = "";
    $("empty-file").hidden = false;
    $("selected-file").hidden = true;
    $("choose-label").textContent = "Seleccionar archivo";
  }
  function discardResult() {
    clearTimeout(pollTimer);
    pollTimer = null;
    job = null;
    $("job-panel").hidden = true;
    window.AMPCFlow.update(null);
    $("status-description").textContent = "";
    $("result-details").replaceChildren();
    for (const url of downloadUrls) URL.revokeObjectURL(url);
    downloadUrls.clear();
    $("form-fields").disabled = closed || uploading;
    document.querySelectorAll(".tab").forEach((tab) => {
      tab.disabled = closed || uploading;
    });
    updateSubmit();
  }
  async function clearJob(resetFile = true) {
    const id = job?.id;
    if (!id || closed || isBusy() || downloading || clearing) return false;
    clearing = true;
    clearCredentials();
    updateSubmit();
    try {
      await json(`/api/jobs/${id}/clear`, { method: "POST", body: "" });
    } finally {
      clearing = false;
      updateSubmit();
    }
    if (closed) return false;
    clearedJobId = id;
    sessionEvents?.postMessage({ cleared: id });
    discardResult();
    if (resetFile) discardSelection();
    hideMessage();
    updateSubmit();
    return true;
  }
  /* A finished result exists only here until it is downloaded. */
  function mayDiscardResult() {
    return job?.status !== "completed" || job.operation === "verify" || job.saved
      || confirm(`No has descargado «${job.download_name}». Si continúas, se eliminará.`);
  }
  async function chooseFile(candidate) {
    if (!candidate || isBusy() || closed || !mayDiscardResult()) return;
    try {
      if (job && !(await clearJob(false))) return;
      file = candidate;
      selectedMagic = "";
      let magic = "";
      try {
        magic = new TextDecoder("ascii").decode(await candidate.slice(0,8).arrayBuffer());
      } catch (_) { /* Server validates the format. */ }
      if (file !== candidate) return;
      selectedMagic = magic;
      $("empty-file").hidden = true;
      $("selected-file").hidden = false;
      $("file-name").textContent = file.name;
      $("file-size").textContent = bytes(file.size);
      $("choose-label").textContent = "Cambiar archivo";
      hideMessage();
      updateLimits();
    } catch (error) {
      message(error.message);
    }
  }
  function appendResult(text) {
    const paragraph = document.createElement("p");
    paragraph.textContent = text;
    $("result-details").appendChild(paragraph);
  }
  function renderJob() {
    if (!job) return;
    $("job-panel").hidden = false;
    window.AMPCFlow.update(job, json);
    const busy = busyStates.has(job.status);
    $("form-fields").disabled = busy;
    document.querySelectorAll(".tab").forEach((tab) => {
      tab.disabled = busy;
    });
    const percent = job.total_bytes
      ? Math.min(
          100,
          Math.max(0, (100 * job.processed_bytes) / job.total_bytes),
        )
      : 0;
    $("progress").value = job.status === "completed" ? 100 : percent;
    $("progress-amount").textContent =
      `${Math.round(job.status === "completed" ? 100 : percent)} %`;
    $("progress-bytes").textContent =       `${bytes(job.processed_bytes)} / ${bytes(job.total_bytes)}`;
    const elapsed = Number(job.elapsed_seconds) || 0;
    const rate = elapsed > 0 ? job.processed_bytes / elapsed : 0;
    const stats = [`Transcurrido: ${duration(elapsed)}`];
    if (busy && elapsed >= 2 && rate > 0 && percent < 100) {
      stats.push(`${bytes(rate)}/s`, `Restante aprox.: ${duration((job.total_bytes-job.processed_bytes)/rate)}`);
    }
    $("progress-stats").hidden = !elapsed;
    $("progress-stats").textContent = stats.join(" · ");
    $("cancel").hidden = !busy;
    $("cancel").disabled = job.status === "cancelling";
    $("clear").hidden = busy;
    $("download").hidden =
      job.status !== "completed" || job.operation === "verify";
    $("result-details").hidden = true;
    $("result-details").replaceChildren();
    $("job-panel").classList.toggle("failed", job.status === "failed");
    $("job-caption").textContent = busy
      ? "OPERACIÓN EN CURSO"
      : "RESULTADO DE LA OPERACIÓN";
    $("status-description").textContent = job.filename;
    if (job.status === "completed") {
      $("status-title").textContent =
        job.operation === "verify"
          ? "Verificación completa correcta"
          : job.operation === "encrypt"
            ? "Tu archivo está cifrado"
            : "Archivo recuperado correctamente";
      $("result-details").hidden = false;
      const result = job.result || {};
      appendResult(
        `Formato: ${result.format || "AMPC"}${result.protection ? ` · ${result.protection}` : ""}`,
      );
      appendResult(
        `Entrada: ${bytes(result.input_bytes)} · ${job.operation === "verify" ? "Contenido comprobado" : "Salida"}: ${bytes(result.output_bytes)}`,
      );
      if (job.download_name) appendResult(`Descarga: ${job.download_name}`);
      if (typeof result.elapsed_seconds === "number")
        appendResult(
          `Tiempo de procesamiento: ${result.elapsed_seconds.toLocaleString("es", { maximumFractionDigits: 2 })} s`,
        );
      for (const warning of result.warnings || []) appendResult(warning);
      $("job-note").textContent =
        job.operation === "verify"
          ? "El contenido se ha verificado sin crear una descarga de texto claro."
          : job.operation === "decrypt" ? "Guarda la descarga de texto claro en una carpeta personal. El navegador controla sus permisos. Conserva el archivo cifrado original." : "Descarga el resultado y conserva tu original hasta comprobar su recuperación.";
    } else if (job.status === "failed") {
      $("status-title").textContent = "La operación no se ha completado";
      $("status-description").textContent =
        job.error || "Comprueba el archivo y la clave de recuperación.";
      $("job-note").textContent =
        "El archivo original se conserva. Limpia el trabajo para volver a intentarlo.";
    } else if (job.status === "cancelled") {
      $("status-title").textContent = "Operación cancelada";
      $("status-description").textContent = "El archivo original se conserva.";
      $("job-note").textContent =
        "Puedes limpiar el trabajo y seleccionar otro archivo.";
    } else {
      $("status-title").textContent =
        job.status === "cancelling"
          ? "Cancelando la operación…"
          : job.operation === "encrypt"
            ? "Cifrando tu archivo…"
            : job.operation === "decrypt"
              ? "Recuperando tu archivo…"
              : "Verificando el archivo completo…";
      $("job-note").textContent =
        job.status === "cancelling"
          ? "El motor termina el bloque en curso antes de cancelar."
          : "El resultado se habilitará al completar todas las comprobaciones.";
    }
    updateSubmit();
  }
  async function poll() {
    clearTimeout(pollTimer);
    pollTimer = null;
    const current = job;
    if (!current || closed) return;
    try {
      if (lostPolls) {
        // The connection may be back.
        await json("/api/config");
        if (job !== current) return;
        lostPolls = 0;
        hideMessage();
      }
      if (busyStates.has(current.status)) {
        const next = await json(`/api/jobs/${current.id}`);
        if (job !== current) return;
        job = next;
        renderJob();
      } else {
        // Config checks whether the result still exists without extending its expiry.
        const state = await json("/api/config");
        if (job !== current) return;
        if (state.job?.id !== current.id) {
          discardResult();
          return;
        }
        // Another tab may have downloaded it.
        job.saved ||= state.job.saved;
      }
      clearTimeout(pollTimer);
      pollTimer = setTimeout(poll, busyStates.has(job.status) ? 300 : 2000);
    } catch (error) {
      if (job !== current) return;
      message(error.message);
      // A short cut, such as the computer going to sleep, must not lose the job.
      if (error.name === "ConnectionError" && ++lostPolls < 4) {
        pollTimer = setTimeout(poll, 1000);
        return;
      }
      lostPolls = 0;
      discardResult();
    }
  }
  async function start(event) {
    event.preventDefault();
    if ($("submit").disabled || !file || downloading || closed || !mayDiscardResult()) return;
    hideMessage();
    try {
      let header = encodeOptions({
        filename: file.name,
        operation,
        academic_trace: operation !== "verify" && $("academic-trace").checked,
        ...(operation === "encrypt" ? { key_id: recoveryId } : { password: $("password").value }),
      });
      if (job && !(await clearJob(false))) return;
      $("academic-trace").checked = false;
      uploading = true;
      uploadController = new AbortController();
      $("form-fields").disabled = true;
      document.querySelectorAll(".tab").forEach((tab) => {
        tab.disabled = true;
      });
      clearCredentials();
      $("job-panel").hidden = false;
      window.AMPCFlow.update(null);
      $("job-caption").textContent = "CARGA LOCAL";
      $("status-title").textContent = "Preparando el archivo…";
      $("status-description").textContent = file.name;
      $("progress").removeAttribute("value");
      $("progress-amount").textContent = "Cargando";
      $("progress-bytes").textContent = bytes(file.size);
      $("progress-stats").hidden = true;
      $("cancel").hidden = false;
      $("cancel").disabled = false;
      $("clear").hidden = true;
      $("download").hidden = true;
      $("result-details").hidden = true;
      const response = await json("/api/jobs", {
        method: "POST",
        body: file,
        signal: uploadController.signal,
        headers: {
          "X-AMPC-Options": header,
          "Content-Type": "application/octet-stream",
        },
      });
      header = "";
      uploading = false;
      uploadController = null;
      if (closed || response.id === clearedJobId) return;
      job = response;
      renderJob();
      await poll();
    } catch (error) {
      uploading = false;
      uploadController = null;
      if (closed) return;
      $("job-panel").hidden = true;
      if (error.name === "ConnectionError")
        message("No se pudo enviar el archivo. Comprueba que AMPC Studio sigue abierto y que el archivo no ha cambiado, y vuelve a elegirlo.");
      else if (error.name !== "AbortError") message(error.message);
      $("form-fields").disabled = false;
      document.querySelectorAll(".tab").forEach((tab) => {
        tab.disabled = false;
      });
      updateSubmit();
      try {
        const state = await json("/api/config");
        if (!closed && state.job && state.job.id !== clearedJobId) {
          job = state.job;
          renderJob();
          await poll();
        }
      } catch (_) {
        /* original error remains visible */
      }
    }
  }
  async function cancel() {
    $("cancel").disabled = true;
    try {
      if (uploadController) uploadController.abort();
      if (!job) {
        const state = await json("/api/config");
        if (!closed && state.job?.id !== clearedJobId) job = state.job;
      }
      if (job) {
        const id = job.id;
        const next = await json(`/api/jobs/${id}/cancel`, {
          method: "POST",
          body: "",
        });
        if (job?.id !== id) return;
        job = next;
        renderJob();
        await poll();
      }
    } catch (error) {
      message(error.message);
    }
  }
  async function download() {
    if (!job || downloading) return;
    const id = job.id;
    downloading = true;
    $("download").disabled = true;
    $("clear").disabled = true;
    updateSubmit();
    try {
      const response = await request(`/api/jobs/${id}/download`);
      const blob = await response.blob();
      if (job?.id !== id) return;
      const objectUrl = URL.createObjectURL(blob);
      downloadUrls.add(objectUrl);
      const anchor = document.createElement("a");
      anchor.href = objectUrl;
      anchor.download = job.download_name || "archivo-ampc.bin";
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      job.saved = true;
      setTimeout(() => {
        if (downloadUrls.delete(objectUrl)) URL.revokeObjectURL(objectUrl);
      }, 30000);
    } catch (error) {
      message(error.message);
    } finally {
      downloading = false;
      $("download").disabled = false;
      $("clear").disabled = false;
      updateSubmit();
    }
  }
  $("choose-file").addEventListener("click", () => $("file-input").click());
  $("file-input").addEventListener("change", () => {
    const [candidate] = $("file-input").files;
    // Otherwise choosing the same file again later would go unnoticed.
    $("file-input").value = "";
    chooseFile(candidate);
  });
  // A file dropped outside the box would replace this page.
  for (const name of ["dragover", "drop"])
    window.addEventListener(name, (event) => {
      if (event.defaultPrevented || !event.dataTransfer?.types.includes("Files")) return;
      event.preventDefault();
      event.dataTransfer.dropEffect = "none";
    });
  for (const name of ["dragenter", "dragover"])
    $("drop-zone").addEventListener(name, (event) => {
      event.preventDefault();
      if (!isBusy()) $("drop-zone").classList.add("dragging");
    });
  for (const name of ["dragleave", "drop"])
    $("drop-zone").addEventListener(name, (event) => {
      event.preventDefault();
      $("drop-zone").classList.remove("dragging");
    });
  $("drop-zone").addEventListener("drop", (event) => {
    if (event.dataTransfer.files.length > 1) {
      message("Selecciona un solo archivo por operación.");
      return;
    }
    chooseFile(event.dataTransfer.files[0]);
  });
  document.querySelectorAll(".tab").forEach((tab) => {
    tab.addEventListener("click", () => selectOperation(tab.dataset.operation));
    tab.addEventListener("keydown", (event) => {
      const tabs = [...document.querySelectorAll(".tab")];
      let index = tabs.indexOf(tab);
      if (event.key === "ArrowRight") index = (index + 1) % tabs.length;
      else if (event.key === "ArrowLeft")
        index = (index + tabs.length - 1) % tabs.length;
      else if (event.key === "Home") index = 0;
      else if (event.key === "End") index = tabs.length - 1;
      else return;
      event.preventDefault();
      selectOperation(tabs[index].dataset.operation, true);
    });
  });
  $("show-password").addEventListener("click", () => {
    const visible = $("password").type === "password";
    $("password").type = visible ? "text" : "password";
    $("show-password").setAttribute("aria-pressed", String(visible));
    $("show-password").setAttribute(
      "aria-label",
      visible ? "Ocultar clave de recuperación" : "Mostrar clave de recuperación",
    );
  });
  $("generate-password").addEventListener("click", async () => {
    if (operation !== "encrypt" || $("generate-password").disabled) return;
    clearCredentials();
    hideMessage();
    const controller = new AbortController();
    keyRequest = controller;
    updateSubmit();
    try {
      const generated = await json("/api/recovery-key", { method: "POST", body: "", signal: controller.signal });
      if (keyRequest !== controller) return;
      recoveryId = generated.key_id;
      $("password").value = generated.recovery_key;
      $("show-password").click();
      $("password").select();
    } catch (error) {
      if (keyRequest === controller) message(error.message);
    } finally {
      if (keyRequest === controller) keyRequest = null;
      updateSubmit();
    }
  });
  $("use-text").addEventListener("click", async () => {
    if (isBusy() || operation !== "encrypt") return;
    const input = $("text-content");
    const textFile = new File([input.value], "texto.txt", {type:"text/plain;charset=utf-8"});
    input.value = "";
    $("text-dialog").close();
    await chooseFile(textFile);
  });
  $("text-dialog").addEventListener("close", () => { $("text-content").value = ""; });
  for (const id of ["password", "confirm-password"])
    $(id).addEventListener("input", updateSubmit);
  $("operation-form").addEventListener("submit", start);
  $("cancel").addEventListener("click", cancel);
  $("download").addEventListener("click", download);
  $("clear").addEventListener("click", () =>
    clearJob().catch((error) => message(error.message)),
  );
  $("nav-files").addEventListener("click", () => $("workspace").focus());
  document.querySelectorAll(".brand, .skip").forEach((link) => {
    link.addEventListener("click", (event) => {
      event.preventDefault();
      $("workspace").focus();
    });
  });
  document
    .querySelectorAll("[data-dialog]")
    .forEach((button) =>
      button.addEventListener("click", () =>
        $(button.dataset.dialog).showModal(),
      ),
    );
  document
    .querySelectorAll("[data-close-dialog]")
    .forEach((button) =>
      button.addEventListener("click", () => button.closest("dialog").close()),
    );
  function closeLocalSession() {
    if (closed) return;
    closed = true;
    uploadController?.abort();
    sessionEvents?.close();
    try {
      sessionStorage.removeItem(storageKey);
    } catch (_) {
      /* Storage can be disabled. */
    }
    token = "";
    history.replaceState(null, "", location.pathname);
    $("session-storage-note").hidden = true;
    $("close-dialog").close();
    $("text-dialog").close();
    $("text-content").value = "";
    clearCredentials();
    discardSelection();
    discardResult();
    $("session-label").textContent = "Sesión cerrada";
    message(
      "La aplicación se está cerrando y limpiando sus temporales. Ya puedes cerrar esta pestaña.",
    );
  }
  sessionEvents?.addEventListener("message", ({ data }) => {
    if (data?.closing === true) closeLocalSession();
    if (typeof data?.cleared === "string") {
      clearedJobId = data.cleared;
      if (job?.id === clearedJobId) discardResult();
    }
  });
  $("confirm-close").addEventListener("click", async () => {
    $("confirm-close").disabled = true;
    try {
      await json("/api/shutdown", { method: "POST", body: "" });
      sessionEvents?.postMessage({ closing: true });
      closeLocalSession();
    } catch (error) {
      $("confirm-close").disabled = false;
      message(error.message);
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && job && !busyStates.has(job.status)) poll();
  });
  window.addEventListener("pagehide", ({ persisted }) => {
    clearCredentials();
    if (persisted) discardResult();
  });
  window.addEventListener("pageshow", ({ persisted }) => {
    if (persisted && !closed) initialize();
  });
  async function initialize() {
    if (!token) {
      message(
        "Falta la sesión de acceso. Abre la dirección completa mostrada por AMPC Studio al iniciar.",
      );
      return;
    }
    try {
      const { job: current, ...settings } = await json("/api/config");
      if (closed) return;
      config = settings;
      $("engine-status").textContent = config.native_engine === true
        ? "Motor C activo · Procesamiento local"
        : config.native_engine === false
          ? "Motor Python · Puede tardar varios minutos"
          : "Motor sin verificar · Abre la sesión más reciente";
      document.querySelectorAll(".version").forEach((element) => {
        element.textContent = config.version;
      });
      if (!job && current && current.id !== clearedJobId) {
        selectOperation(current.operation);
        job = current;
        renderJob();
        poll();
      }
      updateLimits();
    } catch (error) {
      message(error.message);
    }
  }
  initialize();
})();
