/* Signed comment submission client for static Hugo blogs.
   Published comments are baked statically into HTML at build time; this script
   handles ONLY dynamic Web Crypto HMAC-SHA256 signing, optional SHA-256
   proof-of-work (in a same-origin Web Worker), and accessible :user-invalid
   <-> aria-invalid synchronization for POST /v1/comments. */

const root = document.querySelector("[data-comments]");
const form = root?.querySelector("[data-comment-form]");

if (root && form) {
  const endpoint = (root.dataset.commentsEndpoint || "").replace(/\/+$/, "");
  const site = root.dataset.commentsSite || "";
  const post = root.dataset.commentsPost || "";
  const postURL = root.dataset.commentsUrl || window.location.href;
  const lang = root.dataset.commentsLang || document.documentElement.lang || "en";
  const buildToken = root.dataset.commentsToken || "";
  const powBits = Number.parseInt(root.dataset.commentsPowBits || "0", 10) || 0;
  const powRounds = Number.parseInt(root.dataset.commentsPowRounds || "4", 10) || 4;
  const powWorkerURL = root.dataset.commentsPowWorker || "";

  const submitBtn = form.querySelector("[data-comment-submit]");
  const formStatusEl = form.querySelector("[data-comment-form-status]");

  const msg = {
    verifying: root.dataset.msgVerifying || "Verifying…",
    sending: root.dataset.msgSending || "Sending…",
    sent: root.dataset.msgSent || "Check your email to confirm your comment.",
    submitError: root.dataset.msgSubmitError || "Could not reach the comment service. Please try again.",
  };

  const encoder = new TextEncoder();

  const randomHex = (byteCount = 16) => {
    const bytes = new Uint8Array(byteCount);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  };

  const toBase64Url = (buf) => {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };

  const sha256Hex = async (text) => {
    const digest = await crypto.subtle.digest("SHA-256", encoder.encode(text));
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  };

  const digestMeetsTarget = (bytes, bits) => {
    const fullBytes = bits >>> 3;
    const remBits = bits & 7;
    for (let i = 0; i < fullBytes; i++) {
      if (bytes[i] !== 0) return false;
    }
    if (remBits === 0) return true;
    return (bytes[fullBytes] >>> (8 - remBits)) === 0;
  };

  const solvePoWFallback = async (prefix, bits, rounds) => {
    const results = new Array(rounds);
    for (let r = 0; r < rounds; r++) {
      const roundPrefix = `${prefix}${r}\n`;
      for (let counter = 0; ; counter++) {
        const digest = await crypto.subtle.digest("SHA-256", encoder.encode(roundPrefix + counter));
        if (digestMeetsTarget(new Uint8Array(digest), bits)) {
          results[r] = String(counter);
          break;
        }
        if ((counter & 0xff) === 0xff) {
          await new Promise((resolve) => setTimeout(resolve, 0));
        }
      }
    }
    return results.join(",");
  };

  const solvePoW = (prefix, bits, rounds) => {
    if (bits <= 0) return Promise.resolve("");
    if (typeof Worker !== "undefined" && powWorkerURL) {
      return new Promise((resolve) => {
        try {
          const worker = new Worker(powWorkerURL);
          worker.onmessage = (event) => {
            worker.terminate();
            resolve(event.data?.solution || "");
          };
          worker.onerror = () => {
            worker.terminate();
            solvePoWFallback(prefix, bits, rounds).then(resolve);
          };
          worker.postMessage({ prefix, bits, rounds });
        } catch {
          solvePoWFallback(prefix, bits, rounds).then(resolve);
        }
      });
    }
    return solvePoWFallback(prefix, bits, rounds);
  };

  let cachedKeyPromise = null;
  const getHmacKey = () => {
    if (!cachedKeyPromise) {
      cachedKeyPromise = crypto.subtle.importKey(
        "raw",
        encoder.encode(buildToken),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
      );
    }
    return cachedKeyPromise;
  };

  const signPostHeaders = async (rawBody, onPoWStart) => {
    const ts = String(Math.floor(Date.now() / 1000));
    const nonce = randomHex(16);
    const bodyHash = await sha256Hex(rawBody);
    const canonical = `POST\n${site}\n${post}\n${ts}\n${nonce}\n${bodyHash}`;
    const key = await getHmacKey();
    const sigBuf = await crypto.subtle.sign("HMAC", key, encoder.encode(canonical));
    const headers = {
      "X-Comments-Token": buildToken,
      "X-Comments-Timestamp": ts,
      "X-Comments-Nonce": nonce,
      "X-Comments-Signature": toBase64Url(sigBuf),
    };
    if (powBits > 0) {
      onPoWStart?.();
      const powPrefix = `pow\n${site}\n${post}\n${ts}\n${nonce}\n${bodyHash}\n`;
      headers["X-Comments-PoW"] = await solvePoW(powPrefix, powBits, powRounds);
    }
    return headers;
  };

  // List the field's error message (data-error) in aria-describedby only while shown:
  // text that aria-describedby references is announced even when hidden.
  const linkError = (el, shown) => {
    const errorId = el.dataset.error;
    if (!errorId) return;
    const ids = (el.getAttribute("aria-describedby") || "")
      .split(/\s+/)
      .filter((id) => id && id !== errorId);
    if (shown) ids.push(errorId);
    if (ids.length) el.setAttribute("aria-describedby", ids.join(" "));
    else el.removeAttribute("aria-describedby");
  };

  const announcer = document.createElement("div");
  announcer.setAttribute("aria-live", "polite");
  announcer.className = "visually-hidden";
  document.body.append(announcer);
  let announceTimer;
  let announcedField;

  const announceError = (el) => {
    const errorEl = document.getElementById(el.dataset.error || "");
    if (!errorEl) return;
    const labelText = el.labels?.[0]?.textContent?.replace("*", "").trim() || "";
    const prefix = labelText ? `${labelText}: ` : "";
    clearTimeout(announceTimer);
    announcer.textContent = "";
    announcedField = el;
    announceTimer = setTimeout(() => {
      announcer.textContent = prefix + errorEl.textContent.trim();
    }, 500);
  };

  const supportsUserInvalid = CSS.supports("selector(:user-invalid)");
  const flagged = new WeakSet();
  const announced = new WeakSet();

  const syncAria = (el, announce = false) => {
    if (!el?.matches?.("input, textarea") || el.tabIndex === -1) return;
    const invalid = supportsUserInvalid ? el.matches(":user-invalid") : !el.validity.valid;
    if (!supportsUserInvalid) el.classList.toggle("user-invalid-fallback", invalid);
    if (invalid) {
      if (announce && !announced.has(el)) {
        announceError(el);
        announced.add(el);
      }
      el.setAttribute("aria-invalid", "true");
      linkError(el, true);
      flagged.add(el);
    } else if (flagged.has(el) || el.getAttribute("aria-invalid") !== "true") {
      el.setAttribute("aria-invalid", "false");
      linkError(el, false);
      flagged.delete(el);
      announced.delete(el);
      if (announcedField === el) {
        clearTimeout(announceTimer);
        announcer.textContent = "";
      }
    }
  };

  form.addEventListener("blur", (e) => syncAria(e.target, true), true);
  form.addEventListener("input", (e) => {
    if (e.target.hasAttribute("aria-invalid")) syncAria(e.target);
  });
  form.addEventListener("invalid", (e) => {
    announced.add(e.target);
    syncAria(e.target);
  }, true);
  form.addEventListener("reset", () => {
    setTimeout(() => {
      for (const el of form.elements) syncAria(el);
    });
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!form.reportValidity()) {
      const firstInvalid = form.querySelector(":invalid");
      firstInvalid?.focus();
      return;
    }

    const fd = new FormData(form);
    const payload = {
      site,
      post,
      post_url: postURL,
      lang,
      author: String(fd.get("author") || "").trim(),
      email: String(fd.get("email") || "").trim(),
      body: String(fd.get("body") || "").trim(),
      website: String(fd.get("website") || ""),
    };

    const rawBody = JSON.stringify(payload);
    submitBtn.disabled = true;
    formStatusEl.textContent = powBits > 0 ? msg.verifying : msg.sending;
    formStatusEl.dataset.state = "pending";

    try {
      const headers = await signPostHeaders(rawBody, () => {
        formStatusEl.textContent = msg.verifying;
      });
      formStatusEl.textContent = msg.sending;
      const res = await fetch(`${endpoint}/v1/comments`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...headers,
        },
        body: rawBody,
        mode: "cors",
        credentials: "omit",
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      form.reset();
      formStatusEl.textContent = msg.sent;
      formStatusEl.dataset.state = "ok";
    } catch {
      formStatusEl.textContent = msg.submitError;
      formStatusEl.dataset.state = "error";
    } finally {
      submitBtn.disabled = false;
    }
  });
}
