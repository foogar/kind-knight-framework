// Register the example service worker. Serve sw.js from the site root
// ("/sw.js") so its scope is "/" — a copy under /static/ can only
// control /static/.
//
// <link rel="manifest" href="/manifest.webmanifest">
// <meta name="theme-color" content="#111827">
if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("/sw.js").catch(() => {
      // Registration failures (insecure context, unsupported browser)
      // must never break the app.
    });
  });
}
