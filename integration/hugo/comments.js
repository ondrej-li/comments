/* Dynamic signed comments client for ai.ondralinek.cz (and generic Hugo blogs).
   Uses native Web Crypto (HMAC-SHA256 + SHA-256) bound to the build-time ECDSA token,
   renders comments via textContent only (XSS-safe), and syncs :user-invalid with ARIA. */

const root = document.querySelector("[data-comments]");

if (root) {
  const endpoint = (root.dataset.commentsEndpoint || "").replace(/\/+$/, "");
  const site = root.dataset.commentsSite || "";
  const post = root.dataset.commentsPost || "";
  const postURL = root.dataset.commentsUrl || window.location.href;
  const lang = root.dataset.commentsLang || document.documentElement.lang || "en";
  const buildToken = root.dataset.commentsToken || "";

  const listEl = root.querySelector("[data-comment-list]");
  const listStatusEl = root.querySelector("[data-comment-list-status]");
  const form = root.querySelector("[data-comment-form]");
  const submitBtn = root.querySelector("[data-comment-submit]");
  const formStatusEl = root.querySelector("[data-comment-form-status]");

  const msg = {
    loading: root.dataset.msgLoading || "Loading comments…",
    empty: root.dataset.msgEmpty || "No comments yet.",
    loadError: root.dataset.msgError || "Could not load comments right now.",
    sending: root.dataset.msgSending || "Sending…",
    sent: root.dataset.msgSent || "Check your email to confirm and publish your comment.",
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

  const signHeaders = async (method, rawBody = "") => {
    const ts = String(Math.floor(Date.now() / 1000));
    const nonce = randomHex(16);
    let canonical = `${method}\n${site}\n${post}\n${ts}\n${nonce}`;
    if (method === "POST") {
      canonical += `\n${await sha256Hex(rawBody)}`;
    }
    const key = await getHmacKey();
    const sigBuf = await crypto.subtle.sign("HMAC", key, encoder.encode(canonical));
    return {
      "X-Comments-Token": buildToken,
      "X-Comments-Timestamp": ts,
      "X-Comments-Nonce": nonce,
      "X-Comments-Signature": toBase64Url(sigBuf),
    };
  };

  const formatTimestamp = (iso) => {
    try {
      const d = new Date(iso);
      return new Intl.DateTimeFormat(lang, {
        year: "numeric",
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      }).format(d);
    } catch {
      return iso;
    }
  };

  const renderComments = (items) => {
    listEl.replaceChildren();
    if (!items.length) {
      listEl.hidden = true;
      listStatusEl.textContent = msg.empty;
      listStatusEl.hidden = false;
      return;
    }
    for (const c of items) {
      const li = document.createElement("li");
      li.className = "comment-item";
      if (c.id) li.id = `comment-${c.id}`;

      const article = document.createElement("article");
      const header = document.createElement("header");
      header.className = "comment-meta";

      const author = document.createElement("strong");
      author.className = "comment-author";
      author.textContent = c.author || "";

      const time = document.createElement("time");
      time.className = "comment-date mono";
      time.dateTime = c.published_at || "";
      time.textContent = formatTimestamp(c.published_at || "");

      header.append(author, time);

      const body = document.createElement("p");
      body.className = "comment-body";
      body.textContent = c.body || "";

      article.append(header, body);
      li.append(article);
      listEl.append(li);
    }
    listStatusEl.hidden = true;
    listEl.hidden = false;
  };

  const loadComments = async () => {
    if (!endpoint || !site || !post || !buildToken || !crypto?.subtle) {
      listStatusEl.textContent = msg.loadError;
      return;
    }
    try {
      const headers = await signHeaders("GET");
      const query = new URLSearchParams({ site, post });
      const res = await fetch(`${endpoint}/v1/comments?${query.toString()}`, {
        method: "GET",
        headers,
        mode: "cors",
        credentials: "omit",
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      renderComments(Array.isArray(data.comments) ? data.comments : []);
    } catch {
      listStatusEl.textContent = msg.loadError;
    }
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

  if (form) {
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
        const headers = await signHeaders("POST", rawBody);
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

  loadComments();
}
