/* Signed comment submission client for static Hugo blogs.
   Published comments are baked statically into HTML at build time; this script
   handles ONLY dynamic Web Crypto HMAC-SHA256 signing for POST /v1/comments and
   accessible :user-invalid <-> aria-invalid synchronization. */

const root = document.querySelector("[data-comments]");
const form = root?.querySelector("[data-comment-form]");

if (root && form) {
  const endpoint = (root.dataset.commentsEndpoint || "").replace(/\/+$/, "");
  const site = root.dataset.commentsSite || "";
  const post = root.dataset.commentsPost || "";
  const postURL = root.dataset.commentsUrl || window.location.href;
  const lang = root.dataset.commentsLang || document.documentElement.lang || "en";
  const buildToken = root.dataset.commentsToken || "";

  const submitBtn = form.querySelector("[data-comment-submit]");
  const formStatusEl = form.querySelector("[data-comment-form-status]");

  const msg = {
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

  const signPostHeaders = async (rawBody) => {
    const ts = String(Math.floor(Date.now() / 1000));
    const nonce = randomHex(16);
    const canonical = `POST\n${site}\n${post}\n${ts}\n${nonce}\n${await sha256Hex(rawBody)}`;
    const key = await getHmacKey();
    const sigBuf = await crypto.subtle.sign("HMAC", key, encoder.encode(canonical));
    return {
      "X-Comments-Token": buildToken,
      "X-Comments-Timestamp": ts,
      "X-Comments-Nonce": nonce,
      "X-Comments-Signature": toBase64Url(sigBuf),
    };
  };

  // Sync :user-invalid with aria-invalid and dynamic aria-describedby
  // (per references/modern-web-guidance/skills/modern-web-guidance/guides/accessibility/accessible-error-announcement.md).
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
    formStatusEl.textContent = msg.sending;
    formStatusEl.dataset.state = "pending";

    try {
      const headers = await signPostHeaders(rawBody);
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
