// VulnChronix dashboard: light/dark toggle, mobile sidebar, user menu.
(function () {
  var root = document.documentElement;

  // Theme toggle. The choice is saved in this browser only (localStorage).
  document.querySelectorAll("[data-toggle-theme]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("vcx-theme", next); } catch (e) {}
    });
  });

  // Sidebar: slides in on small screens.
  function setSidebar(open) { document.body.classList.toggle("sidebar-open", open); }
  document.querySelectorAll("[data-toggle-sidebar]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      setSidebar(!document.body.classList.contains("sidebar-open"));
    });
  });
  document.querySelectorAll("[data-close-sidebar]").forEach(function (el) {
    el.addEventListener("click", function () { setSidebar(false); });
  });

  // Close the user menu on a click outside it or on Escape.
  var menu = document.querySelector(".usermenu");
  if (menu) {
    document.addEventListener("click", function (e) {
      if (menu.open && !menu.contains(e.target)) menu.open = false;
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") { menu.open = false; setSidebar(false); }
    });
  }
})();
