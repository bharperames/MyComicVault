// The scan page's heavy work, off the page's own thread so the camera, the buttons and the scanning animation never freeze
// (published as scan/worker.js). The page starts it twice: one finds the comic's edges (OpenCV.js, scan/edges.js), while
// aiming and again at the tap; the other runs the two models that name the comic (onnxruntime-web).
// Each message {id, op, ...} is answered {id, ok} or {id, error}.
'use strict';
const ORT = 'https://cdn.jsdelivr.net/npm/onnxruntime-web@1.20.1/dist/';
const sessions = {};
let CV = null;
const ops = {
  // OpenCV.js's module is thenable: passed to a promise it unwraps forever (2026-11-25), so it is only ever kept in CV.
  edges: () => new Promise((ok, bad) => {
    importScripts('https://cdn.jsdelivr.net/npm/@techstark/opencv-js@4.10.0-release.1/dist/opencv.js', 'edges.js' + self.location.search);
    const c = self.cv, t0 = Date.now();
    const t = setInterval(() => { if (c && c.Mat) { clearInterval(t); CV = c; ok(true); } else if (Date.now() - t0 > 60000) { clearInterval(t); bad(new Error('OpenCV did not start')); } }, 50);
  }),
  aim: ({ img }) => ScanEdges.find(CV, img, ScanEdges.QUICK),
  flatten: ({ img }) => { const q = ScanEdges.find(CV, img); return q && ScanEdges.flattened(CV, img, q); },
  model: async ({ name, file }) => {
    if (!self.ort) { importScripts(ORT + 'ort.min.js'); ort.env.wasm.wasmPaths = ORT; }
    sessions[name] = await ort.InferenceSession.create(file, { executionProviders: ['wasm'] });
    return true;
  },
  embed: async ({ name, pixels, n }) => {
    const r = await sessions[name].run({ pixel_values: new ort.Tensor('float32', pixels, [1, 3, n, n]) });
    const t = r.pooler_output || r.last_hidden_state, d = t.dims[t.dims.length - 1];
    return Float32Array.from(t.data.subarray(0, d));            // DINOv2: the first (CLS) token; SigLIP: the pooled vector
  },
};
self.onmessage = async e => {
  const { id, op } = e.data;
  try { self.postMessage({ id, ok: await ops[op](e.data) }); } catch (x) { self.postMessage({ id, error: String(x && x.message || x) }); }
};
