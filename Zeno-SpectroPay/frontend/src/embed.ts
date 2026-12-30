// Runs only when this app is built into the main ZENO app (see scripts/build.mjs). The standalone build
// defines __SP_EMBED__ as null and nothing here runs. In the embedded build the page lives under `base`,
// the API under `api`, and every API call needs the main app's sign-in token.
declare const __SP_EMBED__: { base: string; api: string } | null;

const TOKEN_KEY = "sslscan_admin_token";
const embed = typeof __SP_EMBED__ === "undefined" ? null : __SP_EMBED__;

// Back to the main app's "Choose an application" page. Null in the standalone build, which has no such page.
export const goHome = embed
  ? () => {
      // The main app remembers the chosen application for this tab; forget it so the chooser is shown.
      try { sessionStorage.removeItem("zeno_app_choice"); } catch { /* storage unavailable */ }
      window.location.assign("/overview");
    }
  : null;

if (embed) {
  const { base, api } = embed;
  const nativeFetch = window.fetch.bind(window);
  const signIn = () => window.location.assign("/");

  const apiFetch = async (path: string, options: RequestInit = {}) => {
    const headers = new Headers(options.headers);
    const token = localStorage.getItem(TOKEN_KEY);
    if (token) headers.set("Authorization", `Bearer ${token}`);
    const response = await nativeFetch(api + path.slice("/api".length), { ...options, headers });
    if (response.status === 401) signIn();
    return response;
  };

  window.fetch = (input, options) =>
    typeof input === "string" && input.startsWith("/api/") ? apiFetch(input, options) : nativeFetch(input, options);

  // A root path to a static file or page of this app belongs under `base`.
  const underBase = (path: string) =>
    path.startsWith("/") && !path.startsWith("//") && !path.startsWith("/api/") && !path.startsWith(base);

  // Images and links cannot send the token, so protected files are fetched and shown from memory.
  const blobs = new Map<string, Promise<string>>();
  const blobUrl = (path: string) => {
    let url = blobs.get(path);
    if (!url) {
      url = apiFetch(path).then(async (r) => {
        if (!r.ok) throw Error("Unable to load file.");
        return URL.createObjectURL(await r.blob());
      });
      url.catch(() => blobs.delete(path));
      blobs.set(path, url);
    }
    return url;
  };

  const fix = (node: Element) => {
    if (node instanceof HTMLImageElement) {
      const src = node.getAttribute("src") || "";
      if (src.startsWith("/api/")) {
        node.removeAttribute("src");
        blobUrl(src).then((url) => node.setAttribute("src", url), () => undefined);
      } else if (underBase(src)) node.setAttribute("src", base + src.slice(1));
    } else if (node.tagName === "image" || node.tagName.toLowerCase() === "a") {
      // Links, and the icons drawn inside the SVG diagrams.
      const href = node.getAttribute("href") || "";
      if (underBase(href)) node.setAttribute("href", base + href.slice(1));
    }
  };
  const scan = (node: Node) => {
    if (!(node instanceof Element)) return;
    fix(node);
    node.querySelectorAll("img[src], a[href], image[href]").forEach(fix);
  };
  new MutationObserver((records) => {
    for (const record of records) {
      if (record.type === "attributes") fix(record.target as Element);
      else record.addedNodes.forEach(scan);
    }
  }).observe(document.documentElement, { subtree: true, childList: true, attributes: true, attributeFilter: ["src", "href"] });

  // Exports, snapshots and evidence documents are links to the API.
  document.addEventListener("click", (event) => {
    const link = (event.target as Element | null)?.closest?.('a[href^="/api/"]');
    if (!link) return;
    event.preventDefault();
    const path = link.getAttribute("href") as string;
    // Opened now, inside the click, so the browser does not block it as a pop-up.
    const tab = link.getAttribute("target") === "_blank" ? window.open("", "_blank") : null;
    apiFetch(path).then(async (r) => {
      if (!r.ok) throw Error((await r.json().catch(() => ({}))).error || "Download failed.");
      const url = URL.createObjectURL(await r.blob());
      if (tab) tab.location.href = url;
      else {
        const a = document.createElement("a");
        a.href = url;
        a.download = downloadName(path);
        a.click();
        URL.revokeObjectURL(url);
      }
    }).catch((error) => { tab?.close(); window.alert(error.message); });
  }, true);

  if (!localStorage.getItem(TOKEN_KEY)) signIn();
}

// The same file names the server sends for these paths.
function downloadName(path: string) {
  const [, , kind, id] = path.split("?")[0].split("/");
  if (kind === "snapshot") return "ACE-snapshot.json";
  if (kind === "export") {
    if (id === "xml") return "zeno-firewalk.xml";
    if (id === "json") return "zeno-firewalk.json";
    return `zeno-${id}.csv`;
  }
  return id || "download";
}
