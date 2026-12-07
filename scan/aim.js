// What to tell someone aiming at a comic (scripts/export_static.py SCAN_PAGE), from its outline in the aiming picture: the
// guide box and MARGIN of it on every side. It only advises: Scan works whatever it says. Measured by studies/scan_ready.py.
//   ScanAim.judge(quad | null, w, h) -> 'ready' | 'closer' | 'back' | 'center' | 'none'
(function (root) {
  'use strict';
  const MARGIN = 0.12, FILL = 0.75, OUT = 0.02;       // OUT: of the box, that a cover may pass its line and still count as inside
  function judge(quad, w, h) {
    if (!quad) return 'none';
    const k = 1 + 2 * MARGIN, X = quad.map(p => p[0] / w * k - MARGIN), Y = quad.map(p => p[1] / h * k - MARGIN);
    const x0 = Math.min(...X), x1 = Math.max(...X), y0 = Math.min(...Y), y1 = Math.max(...Y);
    if (x0 < -OUT || y0 < -OUT || x1 > 1 + OUT || y1 > 1 + OUT) return x1 - x0 > 1 || y1 - y0 > 1 ? 'back' : 'center';
    return Math.max(x1 - x0, y1 - y0) >= FILL ? 'ready' : 'closer';
  }
  root.ScanAim = { judge, MARGIN };
})(typeof window !== 'undefined' ? window : globalThis);
