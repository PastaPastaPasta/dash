// Applies a stored light or dark choice before the page paints. Without one the system setting decides.
(function () {
  try {
    var choice = localStorage.getItem("theme");
    if (choice === "light" || choice === "dark") document.documentElement.setAttribute("data-theme", choice);
  } catch (e) {}
})();
