/**
 * PWA assets for the hub (installable iPhone web app). None of these contain data.
 * /manifest.webmanifest, /icon.svg and /apple-touch-icon.png are public (iOS fetches them without cookies);
 * /sw.js is served behind the same auth as /hub.
 */
export const HUB_SW_VERSION = "hub-shell-v1";
export const HUB_PUBLIC_ASSET_PATHS = new Set(["/manifest.webmanifest", "/icon.svg", "/apple-touch-icon.png"]);

export const HUB_ICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 180 180"><rect width="180" height="180" fill="#0e1217"/><rect x="52" y="48" width="20" height="84" rx="3" fill="#e5e9ef"/><rect x="108" y="48" width="20" height="84" rx="3" fill="#e5e9ef"/><rect x="52" y="80" width="76" height="16" fill="#b08d57"/></svg>`;

/** 180x180 PNG (slate background, "H" monogram, brass crossbar), generated once from HUB_ICON_SVG. */
export const HUB_APPLE_TOUCH_ICON_B64 =
  "iVBORw0KGgoAAAANSUhEUgAAALQAAAC0CAIAAACyr5FlAAAFgUlEQVR4AeydwW0UUQyGo9zJAUWiBVIANxLRQRpAnOmAlTgjLR1wRjSQDlDCjQJCETmFBrC015nR2HiePfaHRjnsPD/b3/9pT0Q5v3j5igcCkwTOz/gHgRkCyDEDho/PzpADC2YJIMcsGl4gBw7MEkCOWTS8QA6DA11KkKNL0oY9kcMArUsJcnRJ2rAnchigdSlBji5JG/ZEDgO0LiXI0SVpw56uchj6U5KYAHIkDid6NOSITiBxf+RIHE70aMgRnUDi/siROJzo0ZAjOoHE/ZEjOpzE/ZEjcTjRoyFHdAKJ+yNH4nCiR0OO6AQS90eOxOFEj4Yc0Qkk7o8cicOJHi2vHNFk6M/vyuLAPAG+OebZtH+DHO0VmAeAHPNs2r9BjvYKzANAjnk27d8gRykFfJdBDl+epW5DjlJx+i6DHL48S92GHKXi9F0GOXx5lroNOUrF6bsMcvjyLHVbEzlKZTZsGeQYhnp/jZBjf5kNmzi1HJeXl8fj14eHX4+Pf1Y+clhKpHAYQWkk7aSptF45pByTw1IihVKe9kktx+FwuL29VRGUw1IihSOJSztpKq3XN5XDUiKF60vGn0wtx/XNjY2IuXBwu8FzardLLcfFiwvtPqfz5sJTufanuZ25UDuh7XxqOWwrUeVEgP997gWy4j18c1RM1Wkn5HACWfEa5KiYqtNOyOEEsuI1yFExVaedkMMJZMVrkEOfapsK5GgTtX5R5NAza1OBHG2i1i+KHHpmbSqQo03U+kWRQ8+sTQVytIlav6inHPruVKQmgByp44kdDjli+afujhyp44kdDjli+afujhyp44kdDjli+afujhzB8WRujxyZ0wmeDTmCA8jcHjkypxM8G3IEB5C5fWo5fv/4aH6+f3437DEPKYXIkZkAs80SSP3NMTs1L4YQSCvHkO1pskgAORbx9H6JHL3zX9weORbx9H6JHL3zX9weORbx9H6JHL3zX9weORbx7Oyl87jI4Qy00nXIUSlN512QwxlopeuQo1KazrsghzPQStelluPN+2/m58OXn8Me85BSmFmm1HJkBtdhth5ydEhygx2RYwOoVa5EjipJbrAHcmwAtcqVyFElyQ32QI4NoFa5EjmqJLnBHsixAdQaV57xBwCrBLnFHnxzbEG1yJ3IUSTILdZAji2oFrkTOYoEucUayLEF1SJ3IkeRILdYAznUVPsUIEefrNWbIocaWZ8C5OiTtXpT5FAj61OAHH2yVm+KHGpkfQqQo0/W6k0d5VD3piA5AeRIHlDkeMgRST95b+RIHlDkeMgRST95b+RIHlDkeMgRST95b+SIDSh199RyPP99tsEzFw5uN3hO7Xap5Xi4v9fuczpvLjyVa3+a25kLtRPazqeW43g83t3dPT09rd9NDkuJFK4v+f+T0k6aSuv1V8lhKZHC9SXjT6aWQwgeDp+ur99eXb1e+chhKZHCkSilnTSV1iuHlGNyWEqkcOSc2l6p5dAuw3lfAsjhy7PUbchRKk7fZbLK4bslt5kIIIcJW48i5OiRs2lL5DBh61GEHD1yNm2JHCZsPYqQo0fOpi2Rw4QtZ5H3VMjhTbTQfchRKEzvVZDDm2ih+5CjUJjeqyCHN9FC9yFHoTC9V0EOb6KF7mshR6G8hq6CHENx76sZcuwrr6HTIsdQ3Ptqhhz7ymvotMgxFPe+miHHvvIaOi1yDMW9o2YyKnIIBJ5pAsgxzYVPhQByCASeaQLIMc2FT4UAcggEnmkCyDHNhU+FAHIIBJ5pAsgxzWX+00ZvkKNR2NpVkUNLrNF55GgUtnZV5NASa3QeORqFrV0VObTEGp1HjkZha1f1k0PbmfPpCSBH+ojiBkSOOPbpOyNH+ojiBkSOOPbpOyNH+ojiBvwHAAD//xMcqIsAAAAGSURBVAMAxZfAJPhU6LAAAAAASUVORK5CYII=";

export function hubManifest(hostname: string): Record<string, unknown> {
  return {
    name: "Josh's hub",
    short_name: "Hub",
    description: "Read-only status hub",
    start_url: hostname === "hub.joshsimpson.me" ? "/" : "/hub",
    scope: "/",
    display: "standalone",
    orientation: "any",
    theme_color: "#0e1217",
    background_color: "#0e1217",
    icons: [
      { src: "/icon.svg", sizes: "any", type: "image/svg+xml", purpose: "any" },
      { src: "/apple-touch-icon.png", sizes: "180x180", type: "image/png", purpose: "any" },
    ],
  };
}

/**
 * Network-first for the page, network-only for /hub-api/ (JSON is never put in a cache),
 * cache only the app shell (the page itself and the icon/manifest).
 */
export const HUB_SW_JS = `const CACHE = "__VERSION__";
const SHELL = ["/icon.svg", "/manifest.webmanifest"];
self.addEventListener("install", (e) => {
  self.skipWaiting();
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).catch(() => {}));
});
self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()),
  );
});
self.addEventListener("fetch", (e) => {
  const req = e.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/hub-api/")) return;
  if (req.mode === "navigate" && (url.pathname === "/" || url.pathname === "/hub")) {
    e.respondWith(
      fetch(req)
        .then((res) => {
          if (res.ok && !res.redirected) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(req, copy)); }
          return res;
        })
        .catch(() => caches.match(req).then((hit) => hit || Response.error())),
    );
    return;
  }
  if (SHELL.includes(url.pathname)) {
    e.respondWith(caches.match(req).then((hit) => hit || fetch(req)));
  }
});
`.replace("__VERSION__", HUB_SW_VERSION);

const ASSET_HEADERS = { "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "x-robots-tag": "noindex, nofollow" };

/** Returns the response for a PWA asset path, or null when the path is not one of them. */
export function servePwaAsset(path: string, hostname: string, method: string): Response | null {
  let body: BodyInit;
  let headers: Record<string, string>;
  if (path === "/manifest.webmanifest") {
    body = JSON.stringify(hubManifest(hostname));
    headers = { "content-type": "application/manifest+json; charset=utf-8", "cache-control": "public, max-age=3600" };
  } else if (path === "/icon.svg") {
    body = HUB_ICON_SVG;
    headers = { "content-type": "image/svg+xml", "cache-control": "public, max-age=86400" };
  } else if (path === "/apple-touch-icon.png") {
    const bin = atob(HUB_APPLE_TOUCH_ICON_B64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    body = bytes;
    headers = { "content-type": "image/png", "cache-control": "public, max-age=86400" };
  } else if (path === "/sw.js") {
    body = HUB_SW_JS;
    headers = { "content-type": "text/javascript; charset=utf-8", "cache-control": "no-cache", "service-worker-allowed": "/" };
  } else return null;
  return new Response(method === "HEAD" ? null : body, { headers: { ...headers, ...ASSET_HEADERS } });
}
