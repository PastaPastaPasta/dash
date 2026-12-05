(function () {
  "use strict";
  var toast = document.getElementById("toast");
  var toastTimer;
  function say(text) {
    if (!toast) return;
    toast.textContent = text;
    toast.classList.add("is-shown");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { toast.classList.remove("is-shown"); }, 1800);
  }

  document.addEventListener("click", function (event) {
    var button = event.target.closest("button.copy");
    if (!button) return;
    var value = button.getAttribute("data-copy");
    var done = function () {
      button.classList.add("is-done");
      say("Copied");
      setTimeout(function () { button.classList.remove("is-done"); }, 1500);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(value).then(done, function () { say("Copy failed"); });
    } else {
      var area = document.createElement("textarea");
      area.value = value;
      area.setAttribute("readonly", "");
      area.className = "offscreen";
      document.body.appendChild(area);
      area.select();
      try { document.execCommand("copy"); done(); } catch (e) { say("Copy failed"); }
      document.body.removeChild(area);
    }
  });

  var toggle = document.getElementById("theme-toggle");
  if (toggle) {
    toggle.addEventListener("click", function () {
      var root = document.documentElement;
      var dark = root.getAttribute("data-theme") === "dark" ||
        (!root.getAttribute("data-theme") && window.matchMedia("(prefers-color-scheme: dark)").matches);
      var next = dark ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("theme", next); } catch (e) {}
    });
  }

  // Lists continue at the bottom as the reader gets there. Without script the link is a plain next page.
  function follow(link) {
    if (link.dataset.busy) return;
    link.dataset.busy = "1";
    var target = document.getElementById(link.getAttribute("data-more"));
    fetch(link.href, { credentials: "same-origin" }).then(function (response) {
      if (!response.ok) throw new Error(response.status);
      return response.text();
    }).then(function (text) {
      var page = new DOMParser().parseFromString(text, "text/html");
      var rows = page.getElementById(target.id);
      if (rows) while (rows.firstChild) target.appendChild(rows.firstChild);
      var next = page.querySelector('a.more[data-more="' + target.id + '"]');
      if (next) {
        link.href = next.href;
        delete link.dataset.busy;
        watch(link);
      } else {
        link.parentNode.classList.add("is-end");
        link.remove();
      }
    }).catch(function () { delete link.dataset.busy; });
  }
  var observer = "IntersectionObserver" in window ? new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) {
      if (entry.isIntersecting) { observer.unobserve(entry.target); follow(entry.target); }
    });
  }, { rootMargin: "400px" }) : null;
  function watch(link) { if (observer) observer.observe(link); }
  document.querySelectorAll("a.more[data-more]").forEach(function (link) {
    watch(link);
    link.addEventListener("click", function (event) { event.preventDefault(); follow(link); });
  });

  // A faucet address typed but not sent is not lost to a stray click on a link
  var form = document.querySelector("form.faucet-form");
  if (form) {
    var field = form.querySelector("#address");
    var initial = field.value;
    var sending = false;
    form.addEventListener("submit", function () { sending = true; });
    window.addEventListener("beforeunload", function (event) {
      if (!sending && field.value.trim() && field.value !== initial) { event.preventDefault(); event.returnValue = ""; }
    });
  }
})();
