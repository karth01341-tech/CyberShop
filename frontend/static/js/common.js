/**
 * Shared frontend utilities, navigation shell, and REST helpers for CyberShop.
 */

const CyberShop = (() => {
  let currentUser = null;

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatMoney(amount) {
    return `$${Number(amount || 0).toFixed(2)}`;
  }

  function showToast(message, type = "success") {
    const existing = document.querySelector(".toast");
    if (existing) existing.remove();
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = message;
    document.body.appendChild(el);
    setTimeout(() => el.remove(), 3200);
  }

  async function apiFetch(url, options = {}) {
    const opts = {
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        ...(options.headers || {}),
      },
      ...options,
    };
    const resp = await fetch(url, opts);
    let data = {};
    try {
      data = await resp.json();
    } catch {
      data = {};
    }
    if (!resp.ok) {
      const err = new Error(data.error || `Request failed (${resp.status})`);
      err.status = resp.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function renderProductIcon(iconKey) {
    const icons = {
      network: `<svg width="56" height="56" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><line x1="7" y1="7" x2="7.01" y2="7"/><line x1="7" y1="17" x2="7.01" y2="17"/><line x1="12" y1="10" x2="12" y2="14"/></svg>`,
      key: `<svg width="56" height="56" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="7.5" cy="15.5" r="4.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg>`,
      adapter: `<svg width="56" height="56" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M12 2v5M12 17v5M2 12h5M17 12h5"/></svg>`,
      keyboard: `<svg width="56" height="56" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="2" y="6" width="20" height="12" rx="2"/><path d="M6 10h.01M10 10h.01M14 10h.01M18 10h.01M7 14h10"/></svg>`,
      shield: `<svg width="56" height="56" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
      hub: `<svg width="56" height="56" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="4" y="8" width="16" height="8" rx="2"/><path d="M8 12h.01M12 12h.01M16 12h.01"/></svg>`,
      drive: `<svg width="56" height="56" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="6" y="4" width="12" height="16" rx="2"/><path d="M9 8h6M9 12h6M10 16h4"/></svg>`,
      probe: `<svg width="56" height="56" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 12h4l3-7 4 14 3-7h4"/></svg>`,
      router: `<svg width="56" height="56" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M8 13V6M16 13V8M7 17h.01M11 17h.01"/></svg>`,
      screen: `<svg width="56" height="56" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="2" y="4" width="20" height="14" rx="2"/><path d="M8 21h8M12 18v3"/></svg>`,
    };
    return icons[iconKey] || icons.adapter;
  }

  async function refreshCartBadge() {
    const badge = document.getElementById("nav-cart-count");
    if (!badge) return;
    if (!currentUser) {
      badge.textContent = "0";
      return;
    }
    try {
      const data = await apiFetch("/api/cart");
      badge.textContent = String(data.item_count || 0);
    } catch {
      badge.textContent = "0";
    }
  }

  async function addToCart(productId, quantity = 1) {
    if (!currentUser) {
      showToast("Please sign in with a dummy account to add items to cart.", "error");
      setTimeout(() => {
        window.location.href = "/login";
      }, 900);
      return;
    }
    try {
      const res = await apiFetch("/api/cart", {
        method: "POST",
        body: JSON.stringify({ product_id: productId, quantity }),
      });
      showToast(res.message || "Added to cart.", "success");
      await refreshCartBadge();
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function logout() {
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
      currentUser = null;
      window.location.href = "/";
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function renderChrome() {
    const banner = document.createElement("div");
    banner.className = "lab-banner";
    banner.innerHTML =
      "<strong>CONTROLLED LAB TARGET:</strong> CyberShop uses dummy accounts &amp; simulated checkout only. Do not enter real passwords or personal data.";
    document.body.prepend(banner);

    const headerHost = document.getElementById("site-header");
    if (headerHost) {
      const userLinks = currentUser
        ? `
          <a href="/profile">${escapeHtml(currentUser.username)}</a>
          ${currentUser.role === "admin" ? '<a href="/admin">Admin</a>' : ""}
          <button type="button" class="link-btn" id="nav-logout-btn">Logout</button>
        `
        : `
          <a href="/login">Login</a>
          <a href="/register">Register</a>
        `;

      headerHost.innerHTML = `
        <header class="navbar">
          <div class="container nav-inner">
            <a href="/" class="brand">
              <span class="brand-badge">CS</span>
              <span>CyberShop</span>
            </a>
            <form class="nav-search" id="global-search-form">
              <input type="search" id="global-search-input" placeholder="Search hardware, SKU, category..." />
              <button type="submit">Search</button>
            </form>
            <nav class="nav-links">
              <a href="/">Home</a>
              <a href="/products">Products</a>
              <a href="/feedback">Feedback</a>
              <a href="/labs">Security Labs</a>
              <a href="/cart" class="cart-pill">Cart <span class="cart-count" id="nav-cart-count">0</span></a>
              ${userLinks}
            </nav>
          </div>
        </header>
      `;

      const searchForm = document.getElementById("global-search-form");
      const searchInput = document.getElementById("global-search-input");
      const params = new URLSearchParams(window.location.search);
      if (params.get("q")) searchInput.value = params.get("q");

      searchForm.addEventListener("submit", (e) => {
        e.preventDefault();
        const q = searchInput.value.trim();
        window.location.href = q ? `/products?q=${encodeURIComponent(q)}` : "/products";
      });

      const logoutBtn = document.getElementById("nav-logout-btn");
      if (logoutBtn) logoutBtn.addEventListener("click", logout);
    }

    const footerHost = document.getElementById("site-footer");
    if (footerHost) {
      footerHost.innerHTML = `
        <footer class="footer">
          <div class="container footer-inner">
            <span>CyberShop &mdash; Controlled E-Commerce Target for ML-Based NIDS &amp; XAI Research</span>
            <span>Dummy Data Only &bull; No Real Payment Processing</span>
          </div>
        </footer>
      `;
    }
  }

  async function initPage() {
    try {
      const auth = await apiFetch("/api/auth/me");
      currentUser = auth.user;
    } catch {
      currentUser = null;
    }
    renderChrome();
    await refreshCartBadge();
    return currentUser;
  }

  return {
    initPage,
    apiFetch,
    escapeHtml,
    formatMoney,
    showToast,
    renderProductIcon,
    addToCart,
    refreshCartBadge,
    getUser: () => currentUser,
  };
})();
